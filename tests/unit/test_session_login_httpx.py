import asyncio
import os
import sys


sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from src.services.session_manager import SessionManager


def test_login_success_contains(monkeypatch):
    sm = SessionManager(base_url="http://example.com")

    class DummyResp:
        status_code = 200
        text = "abc success xyz"
        headers = {"set-cookie": ""}
        cookies = {}

        def json(self):
            return {}

    class DummyClient:
        async def request(self, method, url, data=None, headers=None, timeout=None):
            return DummyResp()

    async def fake_ensure_async_client(
        self, base_url=None, timeout=20.0, proxies=None, **kwargs
    ):
        return DummyClient()

    monkeypatch.setattr(SessionManager, "ensure_async_client", fake_ensure_async_client)

    ok = asyncio.run(
        sm.login_httpx(
            {
                "method": "POST",
                "url": "http://example.com/login",
                "success_contains": "success",
            }
        )
    )
    assert ok


def test_login_200_without_indicators_fails(monkeypatch):
    sm = SessionManager(base_url="http://example.com")

    class DummyResp:
        status_code = 200
        text = "login page"
        headers = {}
        cookies = {}

        def json(self):
            return {}

    class DummyClient:
        async def request(self, method, url, data=None, headers=None, timeout=None):
            return DummyResp()

    async def fake_ensure_async_client(
        self, base_url=None, timeout=20.0, proxies=None, **kwargs
    ):
        return DummyClient()

    monkeypatch.setattr(SessionManager, "ensure_async_client", fake_ensure_async_client)

    ok = asyncio.run(
        sm.login_httpx(
            {
                "method": "POST",
                "url": "http://example.com/login",
                "success_status": [200],
            }
        )
    )
    assert not ok
