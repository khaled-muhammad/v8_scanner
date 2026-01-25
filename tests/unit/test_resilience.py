import asyncio

import pytest

from src.services import report
from src.services.dynamic_crawler import DynamicCrawler
from src.utils import database_utils


def test_generate_executive_summary_without_matplotlib(monkeypatch):
    monkeypatch.setattr(report, "plt", None, raising=False)
    html = report.generate_executive_summary(
        [
            {
                "severity": "High",
                "section": "XSS",
                "evidence": "Reflected XSS detected",
                "url": "https://example.com",
                "timestamp": "2024-01-01T00:00:00Z",
            }
        ]
    )
    assert "Severity chart unavailable" in html


@pytest.mark.asyncio
async def test_dynamic_crawler_missing_playwright(monkeypatch):
    monkeypatch.setattr(
        "src.services.dynamic_crawler.async_playwright", None, raising=False
    )
    crawler = DynamicCrawler("https://example.com")
    result = await crawler.crawl()
    assert result["links"] == []
    assert result["forms"] == []
    assert result["inputs"] == []
    assert result["interaction_profile"] is None


def test_init_db_memory_flag():
    conn = database_utils.init_db(":memory:")
    try:
        assert getattr(conn, "_is_memory_fallback", False)
    finally:
        conn.close()
