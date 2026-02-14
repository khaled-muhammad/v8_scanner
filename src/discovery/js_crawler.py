"""
JavaScript-Aware Crawler.

Uses Playwright to render pages and discover:
- Dynamically loaded endpoints (SPA, React, Vue, Angular)
- AJAX/fetch calls
- Form actions and hidden fields
- WebSocket connections
- JavaScript-triggered navigation
"""

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

# Playwright is optional
try:
    from playwright.async_api import async_playwright, Page, Browser
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False


class JSCrawler:
    """
    Playwright-based JavaScript-aware crawler.

    Renders pages with a real browser engine to discover endpoints
    that are invisible to static HTML crawlers.
    """

    def __init__(
        self,
        max_pages: int = 100,
        max_depth: int = 3,
        timeout_ms: int = 15000,
        headless: bool = True,
    ):
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.timeout_ms = timeout_ms
        self.headless = headless
        self._browser: Optional[Any] = None
        self._urls_found: Set[str] = set()
        self._api_calls: Set[str] = set()
        self._forms: List[Dict[str, Any]] = []
        self._js_files: Set[str] = set()

    async def crawl(self, start_url: str) -> Set[str]:
        """
        Crawl a website using a headless browser.

        Returns:
            Set of discovered URLs (pages + API endpoints + form actions)
        """
        if not HAS_PLAYWRIGHT:
            logger.warning("Playwright not installed -- JS crawling disabled")
            return {start_url}

        parsed = urlparse(start_url)
        base_domain = parsed.netloc
        self._urls_found = {start_url}
        visited: Set[str] = set()
        queue: List[tuple] = [(start_url, 0)]

        try:
            pw = await async_playwright().start()
            self._browser = await pw.chromium.launch(headless=self.headless)
            context = await self._browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                ignore_https_errors=True,
            )

            # Intercept network requests to discover API calls
            page = await context.new_page()
            page.on("request", lambda req: self._on_request(req, base_domain))

            while queue and len(visited) < self.max_pages:
                url, depth = queue.pop(0)
                if url in visited or depth > self.max_depth:
                    continue
                visited.add(url)

                try:
                    await page.goto(url, timeout=self.timeout_ms, wait_until="networkidle")
                    # Wait for JS to execute
                    await page.wait_for_timeout(1000)

                    # Extract links from rendered DOM
                    links = await self._extract_links(page, base_domain)
                    for link in links:
                        if link not in visited:
                            self._urls_found.add(link)
                            queue.append((link, depth + 1))

                    # Extract forms
                    forms = await self._extract_forms(page, url)
                    self._forms.extend(forms)

                    # Extract JS file URLs
                    js_urls = await self._extract_js_files(page, base_domain)
                    self._js_files.update(js_urls)

                except Exception as e:
                    logger.debug(f"JS crawler error on {url}: {e}")

            await self._browser.close()
            await pw.stop()

        except Exception as e:
            logger.error(f"JS crawler failed: {e}")

        # Merge all discovered URLs
        all_urls = self._urls_found | self._api_calls
        for form in self._forms:
            if form.get("action"):
                all_urls.add(form["action"])

        logger.info(
            f"JS Crawler: {len(all_urls)} URLs "
            f"({len(self._api_calls)} API calls, "
            f"{len(self._forms)} forms, "
            f"{len(self._js_files)} JS files)"
        )
        return all_urls

    def _on_request(self, request, base_domain: str) -> None:
        """Intercept network requests to discover API endpoints."""
        url = request.url
        parsed = urlparse(url)

        # Skip static resources
        static_ext = {'.png', '.jpg', '.gif', '.css', '.woff', '.woff2', '.ico', '.svg'}
        if any(parsed.path.lower().endswith(ext) for ext in static_ext):
            return

        # Collect API calls (XHR/fetch)
        if request.resource_type in ("xhr", "fetch"):
            if base_domain in parsed.netloc or not parsed.netloc:
                self._api_calls.add(url.split("?")[0])  # Strip query for dedup

        # Collect JS files
        if parsed.path.endswith(".js"):
            self._js_files.add(url)

    async def _extract_links(self, page: "Page", base_domain: str) -> Set[str]:
        """Extract all links from the rendered DOM."""
        links = set()
        try:
            elements = await page.query_selector_all("a[href], [data-href], [data-url]")
            for el in elements:
                href = await el.get_attribute("href") or await el.get_attribute("data-href") or await el.get_attribute("data-url")
                if href:
                    full_url = urljoin(page.url, href)
                    parsed = urlparse(full_url)
                    if base_domain in parsed.netloc:
                        links.add(full_url.split("#")[0])  # Strip fragments
        except Exception:
            pass

        # Also extract from onclick handlers and router links
        try:
            router_links = await page.evaluate("""
                () => {
                    const links = [];
                    // Vue/React router links
                    document.querySelectorAll('[to], [routerlink]').forEach(el => {
                        const to = el.getAttribute('to') || el.getAttribute('routerlink');
                        if (to) links.push(to);
                    });
                    // href in SPAs
                    document.querySelectorAll('[ng-href], [v-bind\\\\:href]').forEach(el => {
                        const href = el.getAttribute('ng-href') || el.getAttribute('v-bind:href');
                        if (href) links.push(href);
                    });
                    return links;
                }
            """)
            for link in (router_links or []):
                full_url = urljoin(page.url, link)
                parsed = urlparse(full_url)
                if base_domain in parsed.netloc:
                    links.add(full_url)
        except Exception:
            pass

        return links

    async def _extract_forms(self, page: "Page", current_url: str) -> List[Dict[str, Any]]:
        """Extract forms with their fields from the rendered DOM."""
        forms = []
        try:
            form_data = await page.evaluate("""
                () => {
                    return Array.from(document.forms).map(form => ({
                        action: form.action || '',
                        method: (form.method || 'GET').toUpperCase(),
                        fields: Array.from(form.elements).filter(el => el.name).map(el => ({
                            name: el.name,
                            type: el.type || 'text',
                            value: el.value || '',
                        })),
                        has_csrf: Array.from(form.elements).some(
                            el => el.name && (
                                el.name.toLowerCase().includes('csrf') ||
                                el.name.toLowerCase().includes('token') ||
                                el.name === '_token'
                            )
                        )
                    }));
                }
            """)
            for fd in (form_data or []):
                action = fd.get("action", "")
                if not action:
                    action = current_url
                forms.append({
                    "action": action,
                    "method": fd.get("method", "GET"),
                    "fields": fd.get("fields", []),
                    "has_csrf": fd.get("has_csrf", False),
                })
        except Exception:
            pass
        return forms

    async def _extract_js_files(self, page: "Page", base_domain: str) -> Set[str]:
        """Extract JavaScript file URLs from the page."""
        js_urls = set()
        try:
            scripts = await page.query_selector_all("script[src]")
            for script in scripts:
                src = await script.get_attribute("src")
                if src:
                    full_url = urljoin(page.url, src)
                    js_urls.add(full_url)
        except Exception:
            pass
        return js_urls

    @property
    def discovered_api_calls(self) -> Set[str]:
        return self._api_calls

    @property
    def discovered_forms(self) -> List[Dict[str, Any]]:
        return self._forms

    @property
    def discovered_js_files(self) -> Set[str]:
        return self._js_files
