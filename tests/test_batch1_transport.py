"""Batch 1 verification tests: Transport, TokenBucket, 429 replay, Response truthiness, and BaseScanner isolation."""

import asyncio
import httpx

from src.core.config import ScannerConfig
from src.core.rate_limiter import RateLimiter
from src.core.scanner_base import BaseScanner
from src.core.token_bucket import TokenBucket
from src.http.client import Client
from src.http.response import Response
from src.http.smart_client import SmartClient


async def test_response_error_is_falsy_and_preserves_multi_set_cookie():
    err = Response.error_response("https://example.test/", "GET", "boom")
    assert err.status_code == 0
    assert not err

    raw = httpx.Response(
        200,
        headers=[
            ("set-cookie", "a=1; Path=/"),
            ("set-cookie", "b=2; Path=/; HttpOnly"),
        ],
        text="ok",
    )
    wrapped = Response.from_httpx(raw)
    assert bool(wrapped) is True
    assert len(wrapped.set_cookies) == 2
    assert any("a=1" in c for c in wrapped.set_cookies)
    assert any("b=2" in c for c in wrapped.set_cookies)


async def test_token_bucket_low_rps_does_not_hang():
    bucket = TokenBucket(rate=0.2, jitter=0.0)
    assert bucket.capacity >= 1
    waited = await asyncio.wait_for(bucket.acquire(1), timeout=2.0)
    assert waited >= 0.0


async def test_rate_limiter_preserves_low_min_rate_on_429():
    rl = RateLimiter(initial_rate=0.2, min_rate=1.0, max_rate=10.0, jitter=0.0)
    assert rl.min_rate == 0.2
    await rl.record_response(429)
    assert rl.current_rate == 0.2


async def test_client_forwards_kwargs_no_leaked_headers(mock_server, mock_transport):
    cfg = ScannerConfig(target_url="https://example.test", requests_per_second=50.0, max_retries=1)
    async with Client(cfg, transport=mock_transport) as client:
        resp = await client.get(
            "https://example.test/admin",
            follow_redirects=False,
        )
    assert resp.status_code == 302
    assert resp.headers.get("location") == "/login"
    sent_headers = {k.lower() for k in mock_server.requests[-1].headers.keys()}
    assert "x-evasion-strategy" not in sent_headers
    assert "x-waf-detected" not in sent_headers


async def test_smart_client_replays_once_on_429(mock_server, mock_transport):
    cfg = ScannerConfig(target_url="https://example.test", requests_per_second=50.0, max_retries=1)
    sc = SmartClient(cfg, transport=mock_transport)
    async with sc:
        resp = await sc.request("GET", "https://example.test/api/limited")
    assert resp.status_code == 200
    assert sc.rate_limits == 1
    assert mock_server.rate_limit_counts["/api/limited"] == 2


async def test_smart_client_preserves_caller_headers_dict(mock_transport):
    cfg = ScannerConfig(
        target_url="https://example.test",
        requests_per_second=50.0,
        auth_cookie="auth=keepme",
    )
    caller_headers = {"X-Custom": "1"}
    async with SmartClient(cfg, transport=mock_transport) as sc:
        sc._persistent_cookies["session_token"] = "tok123"
        resp = await sc.request("GET", "https://example.test/", headers=caller_headers)
    assert resp.status_code == 200
    assert "Cookie" not in caller_headers
    assert "cookie" not in caller_headers


class _DummyScanner(BaseScanner):
    async def scan(self, target: str, **kwargs):
        await asyncio.sleep(0.01)
        await self.log_result(
            section="test",
            url=target,
            param="p",
            payload="v",
            evidence=f"ev:{target}",
        )
        return []


async def test_base_scanner_execute_isolates_concurrent_tasks():
    scanner = _DummyScanner()
    urls = [f"https://example.test/u/{i}" for i in range(20)]
    results = await asyncio.gather(*(scanner.execute(u) for u in urls))
    for url, findings in zip(urls, results):
        assert len(findings) == 1
        assert findings[0]["url"] == url
