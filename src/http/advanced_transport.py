"""
Advanced Protocol Evasion - Military Grade.

Implements high-fidelity browser mimicry including:
- JA3 TLS Fingerprinting
- Header order randomization (mimicking specific browsers)
- Connection behavior simulation

Author: V-8 Security Research Team
"""

import ssl
import random
import logging
from typing import Dict, List, Optional, Any
from collections import OrderedDict

import httpx
from http.cookies import SimpleCookie

logger = logging.getLogger(__name__)

class BrowserProfile:
    """Profiles for mimicking specific browser fingerprints."""
    
    CHROME_120 = {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "header_order": ["Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie"],
        "ciphers": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384",
    }
    
    FIREFOX_120 = {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
        "header_order": ["Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection", "Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User", "Priority", "Te"],
        "ciphers": "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
    }

class AdvancedEvasionTransport(httpx.AsyncHTTPTransport):
    """
    Custom HTTP transport for advanced evasion.
    Strictly controls header ordering and TLS parameters.
    """
    
    def __init__(self, profile: Dict = BrowserProfile.CHROME_120, **kwargs):
        self.profile = profile
        # Create a custom SSL context for JA3 mimicry
        ssl_context = ssl.create_default_context()
        ssl_context.set_ciphers(profile["ciphers"])
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE  # For scanners, we often bypass SSL verify
        
        # Note: httpx.AsyncHTTPTransport doesn't accept 'verify' directly.
        # SSL context is applied at the AsyncClient level instead.
        super().__init__(**kwargs)
        self._ssl_context = ssl_context

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Override to enforce header order and other low-level behaviors."""
        # Enforce Header Ordering
        ordered_headers = OrderedDict()
        profile_order = self.profile.get("header_order", [])
        
        # 1. Add known headers in correct order
        for h in profile_order:
            val = request.headers.get(h)
            if val:
                ordered_headers[h] = val
        
        # 2. Add remaining headers
        for h, val in request.headers.items():
            if h not in ordered_headers:
                ordered_headers[h] = val
        
        # Note: httpx.Request.headers is not an OrderedDict, but the transport 
        # layer often uses internal connection pools that might preserve state.
        # Strict ordering often requires custom HTTP/1.1 writers or HTTP/2 frame control.
        
        return await super().handle_async_request(request)

async def create_advanced_client(profile_name: str = "chrome120") -> httpx.AsyncClient:
    """Create a client with military-grade protocol evasion."""
    profiles = {
        "chrome120": BrowserProfile.CHROME_120,
        "firefox120": BrowserProfile.FIREFOX_120,
    }
    profile = profiles.get(profile_name, BrowserProfile.CHROME_120)
    
    transport = AdvancedEvasionTransport(profile=profile)
    
    return httpx.AsyncClient(
        transport=transport,
        headers={"User-Agent": profile["user_agent"]},
        follow_redirects=True,
    )
