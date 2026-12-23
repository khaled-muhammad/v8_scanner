"""Batch 3 accuracy tests: central deduplication and baseline diffing."""
import httpx
import pytest

from src.core.config import ScannerConfig
from src.http.smart_client import SmartClient
from src.orchestration.orchestrator import ScanOrchestrator
from src.scanners.rce.scanner import RCEScanner
from src.scanners.ssrf.scanner import SSRFScanner


def test_orchestrator_deduplicates_same_path_param_type_across_payloads():
    cfg = ScannerConfig(target_url="http://example.local", auto_cvss=False)
    orch = ScanOrchestrator(cfg)

    orch._add_finding(
        {"url": "http://example.local/search?q=probe_one", "param": "q", "type": "Reflected XSS"},
        scanner="xss",
    )
    orch._add_finding(
        {"url": "http://example.local/search?q=probe_two", "param": "q", "type": "Reflected XSS"},
        scanner="xss",
    )
    orch._add_finding(
        {"url": "http://example.local/search?q=probe_three", "param": "other", "type": "Reflected XSS"},
        scanner="xss",
    )

    assert len(orch._findings) == 2


@pytest.mark.asyncio
async def test_rce_scanner_rejects_plain_reflection():
    def handler(request: httpx.Request) -> httpx.Response:
        # Echo query parameter verbatim (simulates a benign search reflection)
        q = request.url.params.get("q", "")
        return httpx.Response(200, text=f"<html>Results for: {q}</html>")

    transport = httpx.MockTransport(handler)
    cfg = ScannerConfig(target_url="http://example.local/search?q=test", enable_evasion=False)
    async with SmartClient(cfg, transport=transport) as client:
        scanner = RCEScanner(cfg, client)
        vuln = await scanner._test_output_rce(
            "http://example.local/search?q=test",
            {"q": ["test"]},
            "q",
            ";echo v8_rce_$(whoami)_confirmed",
            "<html>Results for: test</html>",
        )
        assert vuln is None


@pytest.mark.asyncio
async def test_ssrf_scanner_ignores_baseline_json_keys():
    def handler(request: httpx.Request) -> httpx.Response:
        # Always returns static debug JSON containing "version": regardless of params
        return httpx.Response(200, json={"status": "ok", "version": "1.2.3"})

    transport = httpx.MockTransport(handler)
    cfg = ScannerConfig(target_url="http://example.local/api/debug", enable_evasion=False)
    async with SmartClient(cfg, transport=transport) as client:
        scanner = SSRFScanner(cfg, client)
        findings = await scanner.scan("http://example.local/api/debug", param_list=["url"])
        assert findings == []
