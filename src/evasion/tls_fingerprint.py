"""
Real TLS Fingerprint Control - Standard Implementation

This module provides REAL TLS fingerprint impersonation, not just header spoofing.

The Problem:
- Python's ssl module doesn't allow custom cipher ordering
- WAFs like Cloudflare detect Python/httpx by TLS fingerprint (JA3)
- Simple header spoofing is ineffective

The Solution:
- Use curl_cffi for real browser impersonation
- Supports Chrome, Firefox, Safari fingerprints
- Actual TLS negotiation matches target browser

Requirements:
    pip install curl_cffi

Author: V-8 Security Research Team
Classification: ADVANCED EVASION
"""

import asyncio
import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Union

logger = logging.getLogger(__name__)

# Check if curl_cffi is available
try:
    from curl_cffi.requests import AsyncSession, Response
    CURL_CFFI_AVAILABLE = True
except ImportError:
    CURL_CFFI_AVAILABLE = False
    logger.warning(
        "⚠️  curl_cffi not installed. TLS fingerprinting will be limited.\n"
        "    Install with: pip install curl_cffi"
    )


class BrowserFingerprint(Enum):
    """
    Supported browser fingerprints.
    
    Each corresponds to a real browser's TLS/JA3 fingerprint.
    """
    # Chrome
    CHROME_120 = "chrome120"
    CHROME_119 = "chrome119"
    CHROME_110 = "chrome110"
    CHROME_107 = "chrome107"
    CHROME_104 = "chrome104"
    CHROME_101 = "chrome101"
    CHROME_99 = "chrome99"
    
    # Firefox
    FIREFOX_120 = "firefox120"
    FIREFOX_117 = "firefox117"
    FIREFOX_110 = "firefox110"
    
    # Safari
    SAFARI_17_0 = "safari17_0"
    SAFARI_16_0 = "safari16_0"
    SAFARI_15_5 = "safari15_5"
    
    # Edge
    EDGE_120 = "edge120"
    EDGE_101 = "edge101"
    
    # Default
    DEFAULT = "chrome120"


@dataclass
class TLSResponse:
    """Normalized response from TLS client."""
    status_code: int
    text: str
    content: bytes
    headers: Dict[str, str]
    url: str
    elapsed: float
    
    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400


class TLSFingerprintClient:
    """
    Standard TLS Fingerprint HTTP Client.
    
    Uses curl_cffi to impersonate real browser TLS fingerprints,
    bypassing WAF detection that relies on JA3/JA3S fingerprinting.
    
    Features:
    - Real browser TLS fingerprints (Chrome, Firefox, Safari, Edge)
    - Proper cipher suite ordering
    - Correct TLS extensions
    - HTTP/2 with proper ALPN
    
    Usage:
        client = TLSFingerprintClient(fingerprint=BrowserFingerprint.CHROME_120)
        
        async with client:
            response = await client.get("https://example.com")
            print(response.text)
    
    Note:
        Falls back to httpx if curl_cffi is not installed,
        but WAF bypass will be less effective.
    """
    
    def __init__(
        self,
        fingerprint: BrowserFingerprint = BrowserFingerprint.CHROME_120,
        timeout: float = 30.0,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        verify_ssl: bool = False,
        proxy: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ):
        """
        Initialize TLS fingerprint client.
        
        Args:
            fingerprint: Browser fingerprint to impersonate
            timeout: Request timeout in seconds
            follow_redirects: Follow HTTP redirects
            max_redirects: Maximum number of redirects
            verify_ssl: Verify SSL certificates
            proxy: Proxy URL (e.g., "http://proxy:8080")
            headers: Default headers for all requests
        """
        self.fingerprint = fingerprint
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.verify_ssl = verify_ssl
        self.proxy = proxy
        self.default_headers = headers or {}
        
        self._session: Optional[Any] = None  # AsyncSession when curl_cffi available
        self._fallback_mode = not CURL_CFFI_AVAILABLE
        
        if self._fallback_mode:
            logger.warning(
                "[TLSClient] curl_cffi not available — falling back to httpx. "
                "TLS fingerprint bypass will be less effective. "
                "Install with: pip install curl_cffi"
            )
        else:
            logger.info(
                f"[TLSClient] Initialized with fingerprint: {fingerprint.value}"
            )
    
    async def __aenter__(self) -> "TLSFingerprintClient":
        """Open session."""
        if not self._fallback_mode:
            self._session = AsyncSession(
                impersonate=self.fingerprint.value,
                timeout=self.timeout,
                verify=self.verify_ssl,
                max_redirects=self.max_redirects if self.follow_redirects else 0,
                proxies={"http": self.proxy, "https": self.proxy} if self.proxy else None,
            )
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Close session."""
        if self._session:
            await self._session.close()
            self._session = None
    
    async def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Union[Dict[str, Any], str, bytes]] = None,
        json: Optional[Dict[str, Any]] = None,
        **kwargs
    ) -> TLSResponse:
        """
        Make HTTP request with TLS fingerprint impersonation.
        
        Args:
            method: HTTP method (GET, POST, etc.)
            url: Request URL
            headers: Request headers
            params: Query parameters
            data: Form data or raw body
            json: JSON body
            **kwargs: Additional arguments
            
        Returns:
            TLSResponse object
        """
        # Merge headers
        merged_headers = {**self.default_headers}
        if headers:
            merged_headers.update(headers)
        
        start_time = asyncio.get_event_loop().time()
        
        if self._fallback_mode:
            return await self._fallback_request(
                method, url, merged_headers, params, data, json, **kwargs
            )
        
        try:
            response = await self._session.request(
                method,
                url,
                headers=merged_headers,
                params=params,
                data=data,
                json=json,
                **kwargs
            )
            
            elapsed = asyncio.get_event_loop().time() - start_time
            
            return TLSResponse(
                status_code=response.status_code,
                text=response.text,
                content=response.content,
                headers=dict(response.headers),
                url=str(response.url),
                elapsed=elapsed,
            )
            
        except Exception as e:
            logger.error(f"[TLSClient] Request failed: {e}")
            raise
    
    async def get(self, url: str, **kwargs) -> TLSResponse:
        """GET request."""
        return await self.request("GET", url, **kwargs)
    
    async def post(self, url: str, **kwargs) -> TLSResponse:
        """POST request."""
        return await self.request("POST", url, **kwargs)
    
    async def put(self, url: str, **kwargs) -> TLSResponse:
        """PUT request."""
        return await self.request("PUT", url, **kwargs)
    
    async def delete(self, url: str, **kwargs) -> TLSResponse:
        """DELETE request."""
        return await self.request("DELETE", url, **kwargs)
    
    async def head(self, url: str, **kwargs) -> TLSResponse:
        """HEAD request."""
        return await self.request("HEAD", url, **kwargs)
    
    async def options(self, url: str, **kwargs) -> TLSResponse:
        """OPTIONS request."""
        return await self.request("OPTIONS", url, **kwargs)
    
    async def _fallback_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        params: Optional[Dict],
        data: Optional[Any],
        json: Optional[Dict],
        **kwargs
    ) -> TLSResponse:
        """Fallback to httpx when curl_cffi not available."""
        import httpx
        
        start_time = asyncio.get_event_loop().time()
        
        async with httpx.AsyncClient(
            verify=self.verify_ssl,
            follow_redirects=self.follow_redirects,
            timeout=self.timeout,
        ) as client:
            response = await client.request(
                method,
                url,
                headers=headers,
                params=params,
                data=data,
                json=json,
            )
            
            elapsed = asyncio.get_event_loop().time() - start_time
            
            return TLSResponse(
                status_code=response.status_code,
                text=response.text,
                content=response.content,
                headers=dict(response.headers),
                url=str(response.url),
                elapsed=elapsed,
            )
    
    def set_fingerprint(self, fingerprint: BrowserFingerprint) -> None:
        """
        Change browser fingerprint.
        
        Note: Requires reopening session.
        """
        self.fingerprint = fingerprint
        logger.info(f"[TLSClient] Fingerprint changed to: {fingerprint.value}")
    
    @staticmethod
    def get_available_fingerprints() -> List[str]:
        """Get list of available browser fingerprints."""
        return [fp.value for fp in BrowserFingerprint]


class AdaptiveTLSClient(TLSFingerprintClient):
    """
    Adaptive TLS Client that rotates fingerprints based on WAF detection.
    
    When a WAF blocks requests, it automatically tries different
    browser fingerprints to find one that works.
    """
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        
        # Fingerprint rotation queue
        self._fingerprint_queue = [
            BrowserFingerprint.CHROME_120,
            BrowserFingerprint.FIREFOX_120,
            BrowserFingerprint.SAFARI_17_0,
            BrowserFingerprint.EDGE_120,
            BrowserFingerprint.CHROME_110,
            BrowserFingerprint.FIREFOX_110,
        ]
        self._current_index = 0
        self._blocked_fingerprints: set = set()
    
    async def request_with_rotation(
        self,
        method: str,
        url: str,
        **kwargs
    ) -> TLSResponse:
        """
        Make request with automatic fingerprint rotation on block.
        
        If request is blocked (403, 429), tries next fingerprint.
        """
        max_attempts = len(self._fingerprint_queue)
        
        for attempt in range(max_attempts):
            fingerprint = self._get_next_fingerprint()
            
            if fingerprint.value in self._blocked_fingerprints:
                continue
            
            self.set_fingerprint(fingerprint)
            
            # Reopen session with new fingerprint
            if self._session:
                await self._session.close()
            
            self._session = AsyncSession(
                impersonate=fingerprint.value,
                timeout=self.timeout,
                verify=self.verify_ssl,
            )
            
            try:
                response = await self.request(method, url, **kwargs)
                
                # Check if blocked
                if response.status_code in (403, 429):
                    logger.warning(
                        f"[AdaptiveTLS] Blocked with {fingerprint.value}, "
                        f"trying next fingerprint..."
                    )
                    self._blocked_fingerprints.add(fingerprint.value)
                    continue
                
                return response
                
            except Exception as e:
                logger.warning(f"[AdaptiveTLS] Error with {fingerprint.value}: {e}")
                continue
        
        raise RuntimeError("All fingerprints blocked by WAF")
    
    def _get_next_fingerprint(self) -> BrowserFingerprint:
        """Get next fingerprint from rotation queue."""
        fp = self._fingerprint_queue[self._current_index]
        self._current_index = (self._current_index + 1) % len(self._fingerprint_queue)
        return fp


# Convenience functions
def create_stealth_client(
    browser: str = "chrome",
    **kwargs
) -> TLSFingerprintClient:
    """
    Create stealth client with appropriate fingerprint.
    
    Args:
        browser: Browser to impersonate (chrome, firefox, safari, edge)
        **kwargs: Additional client arguments
        
    Returns:
        Configured TLSFingerprintClient
    """
    fingerprint_map = {
        "chrome": BrowserFingerprint.CHROME_120,
        "firefox": BrowserFingerprint.FIREFOX_120,
        "safari": BrowserFingerprint.SAFARI_17_0,
        "edge": BrowserFingerprint.EDGE_120,
    }
    
    fp = fingerprint_map.get(browser.lower(), BrowserFingerprint.CHROME_120)
    return TLSFingerprintClient(fingerprint=fp, **kwargs)


__all__ = [
    "TLSFingerprintClient",
    "AdaptiveTLSClient",
    "TLSResponse",
    "BrowserFingerprint",
    "create_stealth_client",
    "CURL_CFFI_AVAILABLE",
]
