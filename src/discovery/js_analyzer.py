"""
JavaScript Static Analyzer.

Extracts API endpoints, secrets, tokens, and internal URLs from
JavaScript source files using regex patterns.
"""

import logging
import re
from typing import Any, Dict, List, Set
from urllib.parse import urljoin

logger = logging.getLogger(__name__)

# Patterns for extracting interesting data from JS files
ENDPOINT_PATTERNS = [
    # Fetch/XHR calls
    re.compile(r'''fetch\s*\(\s*['"](\/[^'"]+)['"]'''),
    re.compile(r'''\.(?:get|post|put|delete|patch)\s*\(\s*['"](\/[^'"]+)['"]'''),
    re.compile(r'''axios\s*\.\w+\s*\(\s*['"](\/[^'"]+)['"]'''),
    re.compile(r'''\.ajax\s*\(\s*\{[^}]*url\s*:\s*['"](\/[^'"]+)['"]'''),
    # API path strings
    re.compile(r'''['"](\/api\/[^'"]+)['"]'''),
    re.compile(r'''['"](\/v[0-9]+\/[^'"]+)['"]'''),
    re.compile(r'''['"](\/graphql[^'"]*)['"]\s'''),
    # Generic path patterns
    re.compile(r'''['"](\/(?:admin|dashboard|settings|profile|auth|login|register|logout|upload|download|export|import|search|users?|accounts?|orders?|products?|items?|config|webhook)[^'"]*)['"]\s'''),
]

SECRET_PATTERNS = [
    ("api_key", re.compile(r'''(?:api[_-]?key|apikey)\s*[:=]\s*['"]([^'"]{10,})['"]''', re.I)),
    ("auth_token", re.compile(r'''(?:auth[_-]?token|access[_-]?token|bearer)\s*[:=]\s*['"]([^'"]{10,})['"]''', re.I)),
    ("aws_key", re.compile(r'''AKIA[0-9A-Z]{16}''')),
    ("private_key", re.compile(r'''-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----''')),
    ("jwt", re.compile(r'''eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}''')),
    ("password", re.compile(r'''(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"]{4,})['"]''', re.I)),
    ("secret", re.compile(r'''(?:secret|client_secret|app_secret)\s*[:=]\s*['"]([^'"]{8,})['"]''', re.I)),
    ("connection_string", re.compile(r'''(?:mongodb|mysql|postgres|redis)://[^'"}\s]+''')),
]

INTERNAL_URL_PATTERNS = [
    re.compile(r'''['"](https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2[0-9]|3[01])\.\d+\.\d+)[^'"]*)['"]\s'''),
    re.compile(r'''['"](https?://[^'"]*\.internal[^'"]*)['"]\s'''),
    re.compile(r'''['"](https?://[^'"]*\.local[^'"]*)['"]\s'''),
]


class JSAnalyzer:
    """
    Extracts security-relevant data from JavaScript source code.
    """

    def __init__(self):
        self.endpoints: Set[str] = set()
        self.secrets: List[Dict[str, str]] = []
        self.internal_urls: Set[str] = set()
        self.source_maps: Set[str] = set()

    async def analyze_js_content(self, content: str, base_url: str = "") -> Dict[str, Any]:
        """
        Analyze JavaScript source code and extract endpoints, secrets, etc.

        Args:
            content: JavaScript source code
            base_url: Base URL for resolving relative paths

        Returns:
            Dict with extracted endpoints, secrets, internal_urls
        """
        endpoints = set()
        secrets = []
        internal_urls = set()

        # Extract endpoints
        for pattern in ENDPOINT_PATTERNS:
            for match in pattern.finditer(content):
                path = match.group(1)
                if base_url:
                    full_url = urljoin(base_url, path)
                    endpoints.add(full_url)
                else:
                    endpoints.add(path)

        # Extract secrets
        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(0)
                if match.groups():
                    value = match.group(1)
                secrets.append({"type": name, "value": value[:100], "truncated": len(value) > 100})

        # Extract internal URLs
        for pattern in INTERNAL_URL_PATTERNS:
            for match in pattern.finditer(content):
                internal_urls.add(match.group(1))

        # Check for source maps
        source_map_match = re.search(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)', content)
        if source_map_match:
            map_url = source_map_match.group(1)
            if base_url:
                map_url = urljoin(base_url, map_url)
            self.source_maps.add(map_url)

        self.endpoints.update(endpoints)
        self.secrets.extend(secrets)
        self.internal_urls.update(internal_urls)

        return {
            "endpoints": list(endpoints),
            "secrets": secrets,
            "internal_urls": list(internal_urls),
            "source_maps": list(self.source_maps),
        }

    async def analyze_from_urls(self, js_urls: Set[str], client=None) -> Dict[str, Any]:
        """
        Download and analyze multiple JS files.

        Args:
            js_urls: Set of JavaScript file URLs
            client: HTTP client to fetch files (SmartClient or httpx)
        """
        if not client or not js_urls:
            return {"endpoints": [], "secrets": [], "internal_urls": []}

        for url in js_urls:
            try:
                response = await client.get(url)
                if response and response.text and len(response.text) < 5_000_000:  # Skip huge files
                    await self.analyze_js_content(response.text, base_url=url)
            except Exception as e:
                logger.debug(f"JS analysis failed for {url}: {e}")

        logger.info(
            f"JS Analyzer: {len(self.endpoints)} endpoints, "
            f"{len(self.secrets)} secrets, "
            f"{len(self.internal_urls)} internal URLs "
            f"from {len(js_urls)} JS files"
        )

        return {
            "endpoints": list(self.endpoints),
            "secrets": self.secrets,
            "internal_urls": list(self.internal_urls),
            "source_maps": list(self.source_maps),
        }
