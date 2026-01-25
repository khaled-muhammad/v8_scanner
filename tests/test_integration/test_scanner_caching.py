import asyncio
import os
import sys
from typing import Optional

import httpx
import pytest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from src.core.base.scanner import BaseScanner  # noqa: E402
from src.utils.cache_providers import CacheFactory  # noqa: E402


class SessionStub:
    def __init__(self, headers: Optional[dict] = None, session_id: str = "session-1"):
        self.headers = headers or {"Authorization": "Bearer token"}
        self._session_id = session_id

    def current_session_id(self) -> str:
        return self._session_id


class SettingsBase:
    enable_shared_cache = True
    cache_profiles = {"default": {"maxsize": 8, "ttl": 60}}
    request_limits = {
        "default": {"concurrency": 2, "rate": {"requests": 10, "interval": 1}}
    }
    error_policy = {
        "default": {
            "max_attempts": 3,
            "retry_statuses": [500, 502, 503],
            "fail_fast_statuses": [400, 401, 403, 404],
            "backoff_base": 0.01,
            "backoff_factor": 2,
            "max_backoff": 0.05,
        }
    }


class DummyScanner(BaseScanner):
    def reset_state(self) -> None:  # pragma: no cover - simple reset
        self.findings = []

    async def scan(
        self, url: str, param_list: Optional[list[str]] = None
    ) -> list[dict]:
        params = param_list or ["q"]
        results: list[dict] = []
        for param in params:
            response = await self._cached_request(url, param, "payload")
            if response is not None:
                results.append({"param": param, "status": response.status_code})
        return results


@pytest.fixture(autouse=True)
def reset_factories():
    CacheFactory.reset()
    BaseScanner._scheduler = None
    BaseScanner._orchestrator = None
    yield
    CacheFactory.reset()
    BaseScanner._scheduler = None
    BaseScanner._orchestrator = None


@pytest.mark.asyncio
async def test_cached_request_avoids_duplicate_network_calls():
    call_counter = {"count": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        call_counter["count"] += 1
        return httpx.Response(200, text="ok", request=request)

    transport = httpx.MockTransport(handler)
    settings = SettingsBase()

    async with httpx.AsyncClient(transport=transport) as client:
        scanner = DummyScanner(
            client, settings, db=None, rule_engine=None, session_manager=SessionStub()
        )
        await scanner.scan("https://example.com", ["q"])
        await scanner.scan("https://example.com", ["q"])

    assert call_counter["count"] == 1


@pytest.mark.asyncio
async def test_scheduler_enforces_concurrency_and_rate_limits():
    request_times: list[float] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        request_times.append(asyncio.get_event_loop().time())
        await asyncio.sleep(0.05)
        return httpx.Response(200, text="ok", request=request)

    transport = httpx.MockTransport(handler)

    class Settings(SettingsBase):
        enable_shared_cache = False
        request_limits = {
            "default": {"concurrency": 1, "rate": {"requests": 1, "interval": 0.1}}
        }

    async with httpx.AsyncClient(transport=transport) as client:
        scanner = DummyScanner(
            client, Settings(), db=None, rule_engine=None, session_manager=SessionStub()
        )

        async def make_request(idx: int):
            await scanner._cached_request(
                "https://example.com", f"p{idx}", f"payload-{idx}"
            )

        await asyncio.gather(*(make_request(i) for i in range(2)))

    assert len(request_times) == 2
    assert request_times[1] - request_times[0] >= 0.045


@pytest.mark.asyncio
async def test_error_policy_retries_on_server_errors():
    attempts = {"count": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(500, text="fail", request=request)
        return httpx.Response(200, text="ok", request=request)

    transport = httpx.MockTransport(handler)

    class Settings(SettingsBase):
        request_limits = {
            "default": {"concurrency": 2, "rate": {"requests": 10, "interval": 1}}
        }
        error_policy = {
            "default": {
                "max_attempts": 3,
                "retry_statuses": [500],
                "fail_fast_statuses": [400],
                "backoff_base": 0.01,
                "backoff_factor": 1.5,
                "max_backoff": 0.05,
            }
        }

    async with httpx.AsyncClient(transport=transport) as client:
        scanner = DummyScanner(
            client, Settings(), db=None, rule_engine=None, session_manager=SessionStub()
        )
        response = await scanner._cached_request("https://example.com", "p", "payload")

    assert attempts["count"] == 2
    assert response is not None
    assert response.status_code == 200
