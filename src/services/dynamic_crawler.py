"""
Dynamic Crawler -- delegates to JSCrawler when Playwright is available,
falls back to basic HTML crawling + API discovery.

Used by BACScanner and other components that need endpoint discovery.
"""

import logging
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


class DynamicCrawler:
    """
    Smart dynamic crawler that uses the best available strategy:
    1. Playwright JS crawler (if available) -- discovers SPA endpoints
    2. FastCrawler HTML crawler -- discovers static links
    3. API discovery -- discovers OpenAPI/GraphQL schemas
    4. JS file analysis -- extracts endpoints from JavaScript
    """

    def __init__(self, client, config=None):
        self.client = client
        self.config = config
        self.visited_urls: Set[str] = set()
        self.api_endpoints: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
        self.secrets: List[Dict[str, str]] = []

    async def crawl(self, start_url: str, depth: int = 3) -> Set[str]:
        """
        Full discovery: JS crawling + HTML crawling + API discovery + JS analysis.

        Args:
            start_url: Starting URL
            depth: Maximum crawl depth

        Returns:
            Set of all discovered URLs
        """
        all_urls: Set[str] = {start_url}

        # 1. Try JS-aware crawler (Playwright)
        try:
            from src.discovery.js_crawler import JSCrawler, HAS_PLAYWRIGHT
            if HAS_PLAYWRIGHT:
                logger.info("[DynamicCrawler] Using Playwright JS crawler")
                js_crawler = JSCrawler(max_pages=100, max_depth=depth)
                js_urls = await js_crawler.crawl(start_url)
                all_urls.update(js_urls)
                self.forms.extend(js_crawler.discovered_forms)

                # Analyze discovered JS files
                if js_crawler.discovered_js_files:
                    from src.discovery.js_analyzer import JSAnalyzer
                    analyzer = JSAnalyzer()
                    result = await analyzer.analyze_from_urls(js_crawler.discovered_js_files, self.client)
                    for ep in result.get("endpoints", []):
                        all_urls.add(ep)
                    self.secrets.extend(result.get("secrets", []))
                    self.api_endpoints.update(result.get("endpoints", []))
        except ImportError:
            logger.debug("[DynamicCrawler] Playwright not available, skipping JS crawl")
        except Exception as e:
            logger.warning(f"[DynamicCrawler] JS crawl error: {e}")

        # 2. HTML crawler fallback
        try:
            from src.discovery.crawler import FastCrawler
            html_crawler = FastCrawler(self.client)
            html_urls = await html_crawler.crawl(start_url)
            all_urls.update(html_urls)
        except Exception as e:
            logger.debug(f"[DynamicCrawler] HTML crawl error: {e}")

        # 3. API schema discovery
        try:
            from src.discovery.api_discovery import APIDiscovery
            api_disc = APIDiscovery()
            api_result = await api_disc.discover(start_url, self.client)
            for ep in api_result.get("endpoints", []):
                all_urls.add(ep)
            self.api_endpoints.update(api_result.get("endpoints", []))
        except Exception as e:
            logger.debug(f"[DynamicCrawler] API discovery error: {e}")

        self.visited_urls = all_urls
        logger.info(f"[DynamicCrawler] Total discovered: {len(all_urls)} URLs")
        return all_urls
