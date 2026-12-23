"""Batch 5 tests: 405 Method Not Allowed bailout + True-Positive Recall verification."""
import httpx
import pytest

from src.core.config import ScannerConfig
from src.http.smart_client import SmartClient
from src.scanners.csrf.scanner import CSRFScanner
from src.scanners.lfi.scanner import LFIScanner
from src.scanners.ssrf.scanner import SSRFScanner
from src.scanners.xss.scanner import XSSScanner


@pytest.mark.asyncio
async def test_lfi_bails_out_immediately_on_405():
    post_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_count
        if request.method == "POST":
            post_count += 1
            return httpx.Response(405, text="Method Not Allowed")
        return httpx.Response(200, text="<html>ok</html>")

    cfg = ScannerConfig(target_url="http://example.local/kb", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = LFIScanner(cfg, client)
        await scanner.scan("http://example.local/kb", param_list=["file"])
        assert post_count == 1


@pytest.mark.asyncio
async def test_ssrf_bails_out_immediately_on_405():
    post_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_count
        if request.method == "POST":
            post_count += 1
            return httpx.Response(405, text="Method Not Allowed")
        return httpx.Response(200, text="<html>ok</html>")

    cfg = ScannerConfig(target_url="http://example.local/kb", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = SSRFScanner(cfg, client)
        await scanner.scan("http://example.local/kb", param_list=["url"])
        assert post_count == 1


@pytest.mark.asyncio
async def test_recall_real_lfi_detected():
    def handler(request: httpx.Request) -> httpx.Response:
        val = request.url.params.get("file", "")
        if "etc/passwd" in val:
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
            )
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="normal file content")

    cfg = ScannerConfig(target_url="http://example.local/report", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = LFIScanner(cfg, client)
        findings = await scanner.scan("http://example.local/report", param_list=["file"])
        assert len(findings) >= 1


@pytest.mark.asyncio
async def test_recall_real_html_xss_detected():
    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=f"<html><body>Search: {q}</body></html>",
        )

    cfg = ScannerConfig(target_url="http://example.local/kb?q=hello", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = XSSScanner(cfg, client)
        findings = await scanner.scan("http://example.local/kb?q=hello")
        assert len(findings) >= 1


@pytest.mark.asyncio
async def test_recall_real_post_csrf_detected():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><body><form method="POST" action="/settings"><input name="email"></form></body></html>',
        )

    cfg = ScannerConfig(target_url="http://example.local/settings", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = CSRFScanner(cfg, client)
        findings = await scanner.scan("http://example.local/settings")
        assert len(findings) >= 1
