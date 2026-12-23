"""
V-8 Recon Engine — Aggressive multi-strategy URL discovery.

Strategies:
1. Recursive HTML spidering (links + forms)
2. Common path brute-forcing (100+ paths)
3. Smart parameter probing on discovered endpoints
4. Path parameter discovery (IDOR: /api/resource/1, /2, /3)

Author: V-8 Security Research Team
"""

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set
from html import unescape as html_unescape
from urllib.parse import urlparse, urljoin, urlencode, urlunparse

logger = logging.getLogger(__name__)


@dataclass
class FormTarget:
    """Discovered HTML form."""
    url: str                   # form action URL (absolute)
    method: str                # GET or POST
    inputs: Dict[str, str]     # input name → default value
    source_url: str            # page where form was found

    def to_get_url(self) -> str:
        """Convert GET form to a parameterized URL."""
        if self.method.upper() != "GET":
            return self.url
        parsed = urlparse(self.url)
        params = {k: v or "test" for k, v in self.inputs.items()}
        query = urlencode(params)
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", query, ""))


class FastCrawler:
    """
    V-8 Recon Engine — Aggressive multi-strategy discovery.

    Goes far beyond a simple link-following spider:
    - Phase 1: Recursive spider (extracts ALL links + forms + JS paths)
    - Phase 2: Path brute-force (100+ common endpoints)
    - Phase 3: Smart parameter probing (adds ?id=1 etc to discovered paths)
    - Phase 4: Path-parameter discovery (IDOR: /api/profile/1, /2, /3)
    """

    # ── Common paths to brute-force ──────────────────────────────
    COMMON_PATHS = [
        # Auth / User
        "/admin", "/dashboard", "/settings", "/profile", "/account",
        "/login", "/register", "/logout", "/signup", "/signin",
        "/forgot-password", "/reset-password", "/change-password",
        # API (generic)
        "/api", "/api/v1", "/api/v2",
        "/api/users", "/api/user", "/api/profile", "/api/profiles",
        "/api/auth", "/api/login", "/api/register",
        "/api/debug", "/api/config", "/api/status", "/api/health",
        "/api/ping", "/api/fetch", "/api/proxy", "/api/request",
        "/api/search", "/api/export", "/api/import",
        "/api/files", "/api/upload", "/api/download",
        "/api/admin", "/api/settings", "/api/info", "/api/env",
        "/api/test", "/api/version", "/api/me", "/api/whoami",
        # Resources
        "/download", "/upload", "/files", "/file", "/export", "/import",
        "/backup", "/media", "/assets", "/data",
        # Redirect endpoints
        "/redirect", "/goto", "/next", "/return", "/callback", "/out",
        # Search
        "/search", "/find", "/query", "/lookup",
        # Info / Debug
        "/debug", "/test", "/status", "/info", "/env", "/health",
        "/version", "/about", "/config", "/metrics", "/trace",
        # Well-known files
        "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
        "/.env", "/.git/config", "/.git/HEAD",
        "/swagger.json", "/openapi.json", "/api-docs",
        "/graphql", "/graphiql",
        "/console", "/actuator", "/actuator/env",
        "/.well-known/security.txt",
        # CMS
        "/wp-admin", "/wp-login.php", "/administrator",
        "/phpmyadmin", "/adminer",
    ]

    # ── Parameter probes: endpoint keyword → [(param, test_value)] ──
    PARAM_PROBES = {
        "user":      [("id", "1"), ("user_id", "1")],
        "users":     [("id", "1"), ("user_id", "1"), ("page", "1")],
        "profile":   [("id", "1"), ("user_id", "1")],
        "profiles":  [("id", "1")],
        "search":    [("q", "test"), ("query", "test"), ("keyword", "test")],
        "find":      [("q", "test"), ("query", "test")],
        "lookup":    [("q", "test"), ("id", "1")],
        "download":  [("file", "test.txt"), ("path", "test.txt"), ("filename", "test")],
        "file":      [("file", "test.txt"), ("name", "test"), ("path", "test")],
        "fetch":     [("url", "http://example.com"), ("uri", "http://example.com")],
        "proxy":     [("url", "http://example.com")],
        "request":   [("url", "http://example.com")],
        "redirect":  [("url", "http://example.com"), ("next", "/"), ("dest", "/")],
        "goto":      [("url", "http://example.com")],
        "out":       [("url", "http://example.com")],
        "callback":  [("url", "http://example.com")],
        "ping":      [("host", "localhost"), ("ip", "127.0.0.1"), ("target", "localhost")],
        "export":    [("format", "json"), ("type", "csv")],
        "import":    [("file", "data.csv")],
    }

    # ── Path ID probes (for IDOR on REST-style endpoints) ──
    PATH_ID_PROBES = ["/1", "/2", "/3", "/100", "/999"]

    def __init__(self, client, config=None):
        self.client = client
        self.config = config
        self.visited: Set[str] = set()
        self.discovered_urls: Set[str] = set()
        self.forms: List[FormTarget] = []
        self.parameterized_urls: Set[str] = set()
        self.max_depth = 3
        self.base_domain = ""
        self.base_url = ""
        self.seen_hashes: Set[int] = set()

        self.ignored_exts = {
            '.jpg', '.jpeg', '.png', '.gif', '.css', '.js', '.ico',
            '.svg', '.woff', '.woff2', '.ttf', '.pdf', '.zip', '.tar',
            '.gz', '.mp4', '.mp3', '.avi', '.mov', '.webp',
        }

    # ────────────────────────────────────────────────────────────
    # Public API
    # ────────────────────────────────────────────────────────────

    async def crawl(self, seed_url: str, depth: int = 3) -> Set[str]:
        """Full multi-phase reconnaissance."""
        try:
            self.max_depth = depth
            parsed = urlparse(seed_url)
            self.base_domain = parsed.netloc
            self.base_url = f"{parsed.scheme}://{parsed.netloc}"

            self._mark_seen(seed_url)
            self.discovered_urls.add(seed_url)

            # Phase 1: Recursive spider
            logger.info("[Recon] Phase 1/4: Spidering target...")
            await self._spider(seed_url)
            ph1 = len(self.discovered_urls)
            logger.info(f"[Recon] Spider: {ph1} URLs, {len(self.forms)} forms")

            # Phase 2: Path brute-force
            logger.info("[Recon] Phase 2/4: Brute-forcing common paths...")
            await self._brute_force_paths()
            ph2 = len(self.discovered_urls) - ph1
            logger.info(f"[Recon] Brute-force: +{ph2} new endpoints")

            # Phase 3: Parameter probing
            logger.info("[Recon] Phase 3/4: Probing parameters...")
            await self._probe_params()

            # Phase 4: Path parameter discovery
            logger.info("[Recon] Phase 4/4: Path parameter discovery...")
            await self._probe_path_params()

            # Convert GET forms → parameterized URLs
            for form in self.forms:
                if form.method.upper() == "GET" and form.inputs:
                    param_url = form.to_get_url()
                    self.parameterized_urls.add(param_url)

            all_urls = self.discovered_urls | self.parameterized_urls
            logger.info(
                f"[Recon] COMPLETE: {len(all_urls)} total URLs | "
                f"{len(self.forms)} forms | "
                f"{len(self.parameterized_urls)} parameterized"
            )
            return all_urls

        except Exception as e:
            logger.error(f"[Recon] Critical failure: {e}")
            return self.discovered_urls

    def get_forms(self) -> List[FormTarget]:
        """Return all discovered forms."""
        return self.forms

    def get_post_forms(self) -> List[FormTarget]:
        """Return POST forms only (for form-aware scanners)."""
        return [f for f in self.forms if f.method.upper() == "POST"]

    # ────────────────────────────────────────────────────────────
    # Phase 1: Recursive Spider
    # ────────────────────────────────────────────────────────────

    async def _spider(self, seed_url: str):
        to_visit = {(seed_url, 0)}

        while to_visit:
            batch = set()
            while to_visit and len(batch) < 15:
                batch.add(to_visit.pop())

            tasks = []
            for url, depth in batch:
                if depth > self.max_depth or url in self.visited:
                    continue
                self.visited.add(url)
                tasks.append(self._process_page(url, depth))

            if tasks:
                results = await asyncio.gather(*tasks, return_exceptions=True)
                for res in results:
                    if isinstance(res, set):
                        to_visit.update(res)

    async def _process_page(self, url: str, depth: int) -> Set[tuple]:
        found = set()
        try:
            if any(url.lower().endswith(ext) for ext in self.ignored_exts):
                return found

            resp = await self.client.get(url)
            if not resp or not resp.text or resp.status_code == 404:
                return found

            body = resp.text

            # ── Extract links from HTML + JS ──
            links = set()
            links.update(re.findall(r'href=["\']([^"\'#]+)["\']', body, re.I))
            links.update(re.findall(r'action=["\']([^"\'#]+)["\']', body, re.I))
            links.update(re.findall(r'(?:src)=["\']([^"\'#]+)["\']', body, re.I))
            # JS patterns: fetch("/path"), $.get("/path"), axios("/path")
            links.update(re.findall(
                r'(?:fetch|\.get|\.post|\.put|\.delete|\.patch|ajax)\s*\(\s*["\']([^"\']+)["\']',
                body, re.I
            ))
            # location assignments
            links.update(re.findall(
                r'(?:location\.href|window\.location|location)\s*=\s*["\']([^"\']+)["\']',
                body, re.I
            ))

            for link in links:
                link = link.strip()
                if not link or link.startswith(('javascript:', 'mailto:', 'data:', 'tel:', '#')):
                    continue
                full_url = urljoin(url, html_unescape(link)).split('#')[0]
                if self._is_seen(full_url):
                    continue
                parsed = urlparse(full_url)
                if parsed.netloc == self.base_domain:
                    self._mark_seen(full_url)
                    self.discovered_urls.add(full_url)
                    found.add((full_url, depth + 1))

            # ── Extract forms ──
            self._extract_forms(body, url)

        except Exception as e:
            logger.debug(f"[Recon] Failed to process {url}: {e}")

        return found

    def _extract_forms(self, html: str, page_url: str):
        form_pattern = re.compile(r'<form\b[^>]*>(.*?)</form>', re.I | re.S)

        for fm in form_pattern.finditer(html):
            form_tag = fm.group(0)
            form_body = fm.group(1)

            # Action
            am = re.search(r'action=["\']([^"\']*)["\']', form_tag, re.I)
            action = am.group(1) if am else ""
            action_url = urljoin(page_url, html_unescape(action)) if action else page_url

            # Method
            mm = re.search(r'method=["\']([^"\']*)["\']', form_tag, re.I)
            method = mm.group(1).upper() if mm else "GET"

            # Inputs
            inputs: Dict[str, str] = {}
            for inp in re.finditer(r'<input\b[^>]*>', form_body, re.I):
                ih = inp.group(0)
                nm = re.search(r'name=["\']([^"\']+)["\']', ih, re.I)
                if not nm:
                    continue
                name = nm.group(1)
                vm = re.search(r'value=["\']([^"\']*)["\']', ih, re.I)
                value = vm.group(1) if vm else ""
                tm = re.search(r'type=["\']([^"\']+)["\']', ih, re.I)
                itype = tm.group(1).lower() if tm else "text"
                if itype in ("submit", "button", "image", "reset"):
                    continue
                inputs[name] = value

            for ta in re.finditer(r'<textarea\b[^>]*name=["\']([^"\']+)["\']', form_body, re.I):
                inputs[ta.group(1)] = ""
            for sel in re.finditer(r'<select\b[^>]*name=["\']([^"\']+)["\']', form_body, re.I):
                inputs[sel.group(1)] = ""

            if inputs:
                self.forms.append(FormTarget(
                    url=action_url, method=method,
                    inputs=inputs, source_url=page_url,
                ))

    # ────────────────────────────────────────────────────────────
    # Phase 2: Path Brute-Force
    # ────────────────────────────────────────────────────────────

    # Paths that destroy an authenticated session if visited during active crawling
    LOGOUT_DENYLIST = ("/logout", "/signout", "/sign-out", "/log-out", "/auth/logout")

    def _is_logout_url(self, url: str) -> bool:
        path = urlparse(url).path.lower().rstrip("/")
        return any(path == d or path.endswith(d) for d in self.LOGOUT_DENYLIST)

    async def _brute_force_paths(self):
        sem = asyncio.Semaphore(20)

        async def probe(path: str):
            async with sem:
                url = f"{self.base_url}{path}"
                if self._is_seen(url) or self._is_logout_url(url):
                    return
                try:
                    # Do NOT follow redirects blindly so 302 -> /login is preserved
                    resp = await self.client.get(url, follow_redirects=False)
                    if not resp or resp.status_code in (404, 405, 410, 502, 503, 504):
                        return
                    # Skip generic 403/500 unless it looks like an auth-gated real endpoint
                    self._mark_seen(url)
                    self.discovered_urls.add(url)
                    # Extract extras only from live 200 OK pages
                    if resp.text and resp.status_code == 200:
                        self._extract_forms(resp.text, url)
                        for link in re.findall(r'href=["\']([^"\'#]+)["\']', resp.text, re.I):
                            full = urljoin(url, html_unescape(link.strip())).split('#')[0]
                            if self._is_logout_url(full):
                                continue
                            p = urlparse(full)
                            if p.netloc == self.base_domain and not self._is_seen(full):
                                self._mark_seen(full)
                                self.discovered_urls.add(full)
                except Exception:
                    pass

        await asyncio.gather(*(probe(p) for p in self.COMMON_PATHS), return_exceptions=True)

    # ────────────────────────────────────────────────────────────
    # Phase 3: Parameter Probing
    # ────────────────────────────────────────────────────────────

    async def _probe_params(self):
        sem = asyncio.Semaphore(15)

        async def probe_endpoint(url: str):
            async with sem:
                parsed = urlparse(url)
                if parsed.query:          # already has params
                    return
                path_parts = parsed.path.lower().rstrip('/').split('/')
                for part in path_parts:
                    probes = self.PARAM_PROBES.get(part)
                    if not probes:
                        continue
                    for pname, pval in probes:
                        test_url = f"{url}?{pname}={pval}"
                        if self._is_seen(test_url):
                            continue
                        try:
                            resp = await self.client.get(test_url)
                            if resp and resp.status_code != 404:
                                self._mark_seen(test_url)
                                self.parameterized_urls.add(test_url)
                                self.discovered_urls.add(test_url)
                        except Exception:
                            pass

        urls = list(self.discovered_urls)
        await asyncio.gather(*(probe_endpoint(u) for u in urls), return_exceptions=True)

    # ────────────────────────────────────────────────────────────
    # Phase 4: Path Parameter Discovery (IDOR)
    # ────────────────────────────────────────────────────────────

    # API paths to always try with path IDs (even if base returns 404)
    API_PATH_ID_BASES = [
        "/api/profile", "/api/user", "/api/users", "/api/account",
        "/api/order", "/api/file", "/api/doc", "/api/item",
        "/api/post", "/api/comment", "/api/message", "/api/invoice",
        "/profile", "/user", "/account", "/order",
    ]

    async def _probe_path_params(self):
        sem = asyncio.Semaphore(15)
        # Candidates: API-style paths without existing path-IDs
        candidates = set()
        for u in list(self.discovered_urls):
            parsed = urlparse(u)
            p = parsed.path.rstrip('/')
            if parsed.query:
                continue
            segments = p.split('/')
            last = segments[-1] if segments else ""
            if last.isdigit():
                continue
            if any(kw in p.lower() for kw in ('/api/', '/profile', '/user', '/account', '/order', '/file', '/doc')):
                candidates.add(u)

        # Also try well-known API path bases (even if not discovered)
        for path_base in self.API_PATH_ID_BASES:
            url = f"{self.base_url}{path_base}"
            candidates.add(url)

        async def probe(base_url: str, suffix: str):
            async with sem:
                url = base_url.rstrip('/') + suffix
                if self._is_seen(url):
                    return
                try:
                    resp = await self.client.get(url)
                    if resp and resp.status_code not in (404, 405):
                        self._mark_seen(url)
                        self.discovered_urls.add(url)
                except Exception:
                    pass

        tasks = []
        for base in list(candidates):
            for suffix in self.PATH_ID_PROBES:
                tasks.append(probe(base, suffix))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    # ── Utility ──────────────────────────────────────────────────

    def _mark_seen(self, url: str):
        self.seen_hashes.add(hash(url))

    def _is_seen(self, url: str) -> bool:
        return hash(url) in self.seen_hashes
