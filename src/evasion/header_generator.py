"""
Header Generator - Realistic Browser Headers

Generates HTTP request headers that emulate real browsers.
Focuses on correct header ordering and values for specific browser versions.

Author: V-8 Security Research Team
"""

import secrets
import logging
from typing import Dict, Optional, List
from enum import Enum
from urllib.parse import urlparse

logger = logging.getLogger(__name__)



class BrowserType(Enum):
    """Supported browser types"""
    CHROME_122 = "chrome_122"
    FIREFOX_123 = "firefox_123"
    EDGE_122 = "edge_122"
    SAFARI_17 = "safari_17"


class Platform(Enum):
    """Supported platforms"""
    WINDOWS_10 = "windows_10"
    WINDOWS_11 = "windows_11"
    MACOS_14 = "macos_14"
    LINUX = "linux"


class HeaderGenerator:
    """
    Realistic Browser Header Generator.
    
    Produces RFC-compliant headers matching specific browser profiles
    to blend in with legitimate traffic.
    """
    
    # =================================================================
    # HEADER PROFILES: Based on real browser captures
    # =================================================================
    
    CHROME_FINGERPRINT_POOL = [
        # Chrome 122 on Windows 10
        {
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
            'sec_ch_ua': '"Chromium";v="122", "Not(A:Brand";v="24", "Google Chrome";v="122"',
            'sec_ch_ua_platform': '"Windows"',
            'viewport_width': '1920', 'viewport_height': '1080',
            'device_memory': '8', 'dpr': '1'
        },
        # Chrome 122 on Windows 11
        {
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
            'sec_ch_ua': '"Chromium";v="122", "Not(A:Brand";v="24", "Google Chrome";v="122"',
            'sec_ch_ua_platform': '"Windows"',
            'viewport_width': '1366', 'viewport_height': '768',
            'device_memory': '16', 'dpr': '1.25'
        },
        # Chrome 122 on macOS
        {
            'user_agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
            'sec_ch_ua': '"Chromium";v="122", "Not(A:Brand";v="24", "Google Chrome";v="122"',
            'sec_ch_ua_platform': '"macOS"',
            'viewport_width': '1440', 'viewport_height': '900',
            'device_memory': '8', 'dpr': '2'
        },
    ]
    
    FIREFOX_FINGERPRINT_POOL = [
        # Firefox 123 on Windows
        {
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0',
            'viewport_width': '1920', 'viewport_height': '1080'
        },
        # Firefox 123 on Linux
        {
            'user_agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0',
            'viewport_width': '1920', 'viewport_height': '1080'
        },
    ]
    
    # JA3 FINGERPRINT POOL
    JA3_FINGERPRINT_POOL = [
        '771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0',
        '771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0',
    ]
    
    ACCEPT_LANGUAGES = [
        'en-US,en;q=0.9',
        'en-GB,en;q=0.9',
        'en-US,en;q=0.9,es;q=0.8',
    ]
    
    def __init__(
        self, 
        browser_type: BrowserType = BrowserType.CHROME_122,
        platform: Platform = Platform.WINDOWS_10,
        randomize: bool = True
    ):
        self.browser_type = browser_type
        self.platform = platform
        self.randomize = randomize
        
        if randomize:
            if browser_type in (BrowserType.CHROME_122, BrowserType.EDGE_122):
                self._active_fingerprint = secrets.choice(self.CHROME_FINGERPRINT_POOL)
            else:
                self._active_fingerprint = secrets.choice(self.FIREFOX_FINGERPRINT_POOL)
            self._active_ja3 = secrets.choice(self.JA3_FINGERPRINT_POOL)
        else:
            self._active_fingerprint = self.CHROME_FINGERPRINT_POOL[0]
            self._active_ja3 = self.JA3_FINGERPRINT_POOL[0]
    
    def get_headers(
        self,
        url: str,
        referer: Optional[str] = None,
        method: str = 'GET'
    ) -> Dict[str, str]:
        """Generate complete headers for a request."""
        if self.browser_type == BrowserType.CHROME_122:
            return self._get_chrome_122_headers(url, referer, method)
        elif self.browser_type == BrowserType.FIREFOX_123:
            return self._get_firefox_123_headers(url, referer, method)
        else:
            return self._get_chrome_122_headers(url, referer, method)
    
    def _get_chrome_122_headers(
        self,
        url: str,
        referer: Optional[str],
        method: str
    ) -> Dict[str, str]:
        """Generate Chrome 122 headers."""
        fp = self._active_fingerprint
        
        # Calculate Sec-Fetch-* values
        sec_fetch_site = self._calculate_fetch_site(url, referer)
        sec_fetch_mode = self._calculate_fetch_mode(method)
        sec_fetch_dest = 'document' if method == 'GET' else 'empty'
        
        headers = {}
        headers['Connection'] = 'keep-alive'
        
        if method == 'GET':
            headers['Cache-Control'] = 'max-age=0'
        
        headers['sec-ch-ua'] = fp.get('sec_ch_ua', '')
        headers['sec-ch-ua-mobile'] = '?0'
        headers['sec-ch-ua-platform'] = fp.get('sec_ch_ua_platform', '"Windows"')
        
        if method == 'GET':
            headers['Upgrade-Insecure-Requests'] = '1'
        
        headers['User-Agent'] = fp['user_agent']
        
        if method == 'GET':
            headers['Accept'] = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'
        else:
            headers['Accept'] = '*/*'
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        
        headers['Sec-Fetch-Site'] = sec_fetch_site
        headers['Sec-Fetch-Mode'] = sec_fetch_mode
        headers['Sec-Fetch-User'] = '?1' if method == 'GET' else '?0'
        headers['Sec-Fetch-Dest'] = sec_fetch_dest
        
        if referer:
            headers['Referer'] = referer
        
        headers['Accept-Encoding'] = 'gzip, deflate, br'
        headers['Accept-Language'] = secrets.choice(self.ACCEPT_LANGUAGES) if self.randomize else self.ACCEPT_LANGUAGES[0]
        
        return headers
    
    def _get_firefox_123_headers(
        self,
        url: str,
        referer: Optional[str],
        method: str
    ) -> Dict[str, str]:
        """Generate Firefox 123 headers."""
        fp = self._active_fingerprint
        
        headers = {}
        headers['User-Agent'] = fp['user_agent']
        headers['Accept'] = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8'
        headers['Accept-Language'] = secrets.choice(self.ACCEPT_LANGUAGES) if self.randomize else 'en-US,en;q=0.5'
        headers['Accept-Encoding'] = 'gzip, deflate, br'
        headers['Connection'] = 'keep-alive'
        headers['Upgrade-Insecure-Requests'] = '1'
        
        if referer:
            headers['Referer'] = referer
        
        if method == 'GET':
            headers['Cache-Control'] = 'max-age=0'
        
        return headers
    
    def _calculate_fetch_site(self, url: str, referer: Optional[str]) -> str:
        if not referer:
            return 'none'
        try:
            url_parsed = urlparse(url)
            ref_parsed = urlparse(referer)
            if (url_parsed.netloc == ref_parsed.netloc and
                url_parsed.scheme == ref_parsed.scheme):
                return 'same-origin'
            return 'cross-site'
        except Exception:
            return 'cross-site'
    
    def _calculate_fetch_mode(self, method: str) -> str:
        return 'navigate' if method == 'GET' else 'cors'

    def get_tls_fingerprint(self) -> Dict:
        """
        Get TLS/JA3 fingerprint metadata for this browser profile.
        
        WARNING: This method returns fingerprint DATA but does NOT modify
        the actual TLS handshake. To apply JA3 fingerprints at the TLS layer,
        use curl_cffi or a custom TLS library. This is provided for documentation
        and future integration purposes only.
        
        Returns:
            Dict with tls_version, cipher_suites, and ja3 string
        """
        return {
            'tls_version': 'TLS 1.3',
            'cipher_suites': [
                'TLS_AES_128_GCM_SHA256',
                'TLS_AES_256_GCM_SHA384',
                'TLS_CHACHA20_POLY1305_SHA256'
            ],
            'ja3': self._active_ja3
        }
