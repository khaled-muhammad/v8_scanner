"""Batch 4 precision tests: HTML entity unescaping, XSS Content-Type gate,
LFI/SSRF baseline diffing on hosts/file/log indicators, and CSRF POST-only form gate."""
import httpx
import pytest

from src.core.config import ScannerConfig
from src.discovery.crawler import FastCrawler
from src.http.smart_client import SmartClient
from src.scanners.csrf.scanner import CSRFScanner
from src.scanners.lfi.scanner import LFIScanner
from src.scanners.ssrf.scanner import SSRFScanner
from src.scanners.xss.scanner import XSSScanner


@pytest.mark.asyncio
async def test_crawler_unescapes_html_entities_in_links():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<a href="/api/v1/kb/search?q=sql&amp;sort=asc&amp;order=desc">Search</a>',
            )
        return httpx.Response(200, text="ok")

    cfg = ScannerConfig(target_url="http://example.local/", enable_evasion=False, crawl_depth=1, crawl_max_urls=10)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        crawler = FastCrawler(client, cfg)
        urls = await crawler.crawl("http://example.local/")
        assert any("sort=asc&order=desc" in u for u in urls)
        assert not any("amp;sort" in u for u in urls)


@pytest.mark.asyncio
async def test_xss_skips_json_content_type():
    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            text=f'{{"query": "{q}"}}',
        )

    cfg = ScannerConfig(target_url="http://example.local/api/search?q=test", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = XSSScanner(cfg, client)
        findings = await scanner.scan("http://example.local/api/search?q=test")
        assert findings == []


@pytest.mark.asyncio
async def test_lfi_ignores_127_0_0_1_and_baseline_log_text():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/xml"},
            text='<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1:5005/kb</loc></url></urlset>',
        )

    cfg = ScannerConfig(target_url="http://example.local/sitemap.xml", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = LFIScanner(cfg, client)
        findings = await scanner.scan("http://example.local/sitemap.xml", param_list=["file"])
        assert findings == []


@pytest.mark.asyncio
async def test_ssrf_ignores_baseline_unix_article():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<html><body>Example unix config: root:x:0:0:root and PATH=/usr/bin</body></html>",
        )

    cfg = ScannerConfig(target_url="http://example.local/kb/unix-config", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = SSRFScanner(cfg, client)
        findings = await scanner.scan("http://example.local/kb/unix-config", param_list=["url"])
        assert findings == []


@pytest.mark.asyncio
async def test_csrf_ignores_get_search_forms():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><body><form method="GET" action="/search"><input name="q"></form></body></html>',
        )

    cfg = ScannerConfig(target_url="http://example.local/kb", enable_evasion=False)
    async with SmartClient(cfg, transport=httpx.MockTransport(handler)) as client:
        scanner = CSRFScanner(cfg, client)
        findings = await scanner.scan("http://example.local/kb")
        assert findings == []
