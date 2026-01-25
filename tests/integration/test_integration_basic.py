import asyncio
import os
import sys

import pytest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from src.services.session_manager import SessionManager  # noqa: E402
from src.utils.http_utils import get_headers  # noqa: E402


def test_integration_headers_login_and_wildcard(monkeypatch):
    # Deterministic headers
    h1 = get_headers(deterministic=True, seed=7)
    h2 = get_headers(deterministic=True, seed=7)
    assert h1["User-Agent"] == h2["User-Agent"]

    # Session login via success_contains
    sm = SessionManager(base_url="http://example.com")

    class DummyResp:
        status_code = 200
        text = "great success!"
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

    # URL handler host scope (skip if module missing)
    try:
        from src.services.url_handler import UrlHandler
    except Exception:
        pytest.skip("Module not available; skipping URL handler scope assertion")

    url_handler = UrlHandler(
        "http://example.com", allowed_host_patterns=["*.example.com"]
    )
    assert url_handler.host_in_scope("http://sub.example.com:80/path")
