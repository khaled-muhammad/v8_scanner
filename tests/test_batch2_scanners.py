"""Batch 2 verification tests: IDOR zero-FP on dynamic Vercel 404s, real IDOR detection,
WAF/ResponseClassifier accuracy, Crawler /logout guard, and safe non-mutating CSRF."""

from src.core.config import ScannerConfig
from src.core.response_classifier import ResponseClassifier, ResponseType
from src.discovery.crawler import FastCrawler
from src.evasion.waf_prober import WAFProber
from src.http.smart_client import SmartClient
from src.scanners.csrf.scanner import CSRFScanner
from src.scanners.idor.scanner import IDORScanner


async def test_idor_zero_fp_on_vercel_dynamic_404(mock_transport):
    cfg = ScannerConfig(target_url="https://example.test", requests_per_second=50.0)
    async with SmartClient(cfg, transport=mock_transport) as sc:
        scanner = IDORScanner(config=cfg, client=sc)
        findings = await scanner.execute("https://example.test/api/profile/100")
    assert findings == []


async def test_idor_detects_real_2xx_idor_and_deduplicates(mock_transport):
    cfg = ScannerConfig(
        target_url="https://example.test",
        requests_per_second=50.0,
        auth_cookie="session_token=valid_session_abc",
    )
    async with SmartClient(cfg, transport=mock_transport) as sc:
        scanner = IDORScanner(config=cfg, client=sc)
        f1 = await scanner.execute("https://example.test/api/records/1")
        f2 = await scanner.execute("https://example.test/api/records/2")
    assert len(f1) == 1
    assert f1[0]["type"] == "IDOR"
    # Second call with same base path /api/records should be deduplicated
    assert f2 == []


def test_waf_prober_no_generic_server_header_for_modsecurity():
    sig = WAFProber.WAF_SIGNATURES["modsecurity"]
    assert "server" not in [h.lower() for h in sig["headers"]]


def test_response_classifier_no_fp_on_plain_403_or_normal_200():
    clf = ResponseClassifier()
    r403 = clf.classify(status_code=403, body="Forbidden")
    assert r403.response_type == ResponseType.AUTH_REQUIRED

    r200 = clf.classify(
        status_code=200,
        body="<html><body>" + ("x" * 9000) + "<noscript>Enable JavaScript</noscript></body></html>",
    )
    assert r200.response_type == ResponseType.SUCCESS


async def test_crawler_skips_logout_and_preserves_302(mock_server, mock_transport):
    cfg = ScannerConfig(
        target_url="https://example.test",
        requests_per_second=50.0,
        auth_cookie="session_token=valid_session_abc",
    )
    async with SmartClient(cfg, transport=mock_transport) as sc:
        crawler = FastCrawler(sc, cfg)
        crawler.base_url = "https://example.test"
        crawler.base_domain = "example.test"
        await crawler._brute_force_paths()
    assert "valid_session_abc" not in mock_server.logged_out_sessions
    assert not any(r.url.path == "/logout" for r in mock_server.requests)


async def test_csrf_skips_login_and_never_mutates_settings(mock_server, mock_transport):
    cfg = ScannerConfig(
        target_url="https://example.test",
        requests_per_second=50.0,
        auth_cookie="session_token=valid_session_abc",
    )
    async with SmartClient(cfg, transport=mock_transport) as sc:
        scanner = CSRFScanner(config=cfg, client=sc)
        login_findings = await scanner.execute("https://example.test/login")
        settings_findings = await scanner.execute("https://example.test/settings")
    assert login_findings == []
    assert not mock_server.db_mutated
    assert settings_findings == []
