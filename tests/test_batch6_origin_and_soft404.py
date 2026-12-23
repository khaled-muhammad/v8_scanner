"""Batch 6 tests: InfoDisclosure once-per-origin guard and APIDiscovery SPA soft-404 filter."""
import httpx
import pytest

from src.core.config import ScannerConfig
from src.discovery.api_discovery import APIDiscovery
from src.http.smart_client import SmartClient
from src.scanners.info_disclosure.scanner import InfoDisclosureScanner
from src.scanners.ssrf.scanner import SSRFScanner


@pytest.mark.asyncio
async def test_info_disclosure_probes_static_paths_once_per_origin():
    debug_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal debug_hits
        if request.url.path == "/api/debug":
            debug_hits += 1
        return httpx.Response(404, text="Not Found")

    cfg = ScannerConfig(target_url="http://example.local/page1", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = InfoDisclosureScanner(cfg, client)
        await scanner.scan("http://example.local/page1")
        await scanner.scan("http://example.local/page2")
        await scanner.scan("http://example.local/page3")
        assert debug_hits == 1


@pytest.mark.asyncio
async def test_api_discovery_filters_spa_soft_404():
    spa_shell = "<!DOCTYPE html><html><body><div id='root'>SPA App Shell</div></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/users":
            return httpx.Response(200, json={"users": []})
        return httpx.Response(200, headers={"content-type": "text/html"}, text=spa_shell)

    cfg = ScannerConfig(target_url="http://example.local/", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        disc = APIDiscovery()
        found = await disc._probe_common_patterns("http://example.local/", client)
        assert "http://example.local/api/users" in found
        assert len(found) == 1


@pytest.mark.asyncio
async def test_ssrf_does_not_fire_on_plain_fast_json_api():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "items": []})

    cfg = ScannerConfig(target_url="http://example.local/api/items", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = SSRFScanner(cfg, client)
        findings = await scanner.scan("http://example.local/api/items", param_list=["url"])
        assert findings == []

