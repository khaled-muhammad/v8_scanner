"""
V-8 Scanner -  HTTP Client (Refactored)

HTTP Client واحد موحد - أقل من 250 سطر.
Response types في response.py.

Author: V-8 Security Research Team
"""

import asyncio
import logging
import time
from typing import Any, Dict, Optional, Union

import httpx

from src.core.config import ScannerConfig
from src.core.rate_limiter import RateLimiter, get_global_limiter
from src.http.response import Response, ClientStats

logger = logging.getLogger(__name__)


class Client:
    """
     HTTP Client - Single Point of Entry.
    
    Features:
    - Automatic retry with backoff
    - Rate limiting
    - Evasion pipeline integration
    - Metrics collection
    
    Usage:
        async with Client(config) as client:
            response = await client.get("https://example.com")
    """
    
    def __init__(
        self,
        config: Optional[ScannerConfig] = None,
        rate_limiter: Optional[RateLimiter] = None,
        enable_evasion: bool = True,
    ):
        self.config = config or ScannerConfig()
        self.rate_limiter = rate_limiter or get_global_limiter()
        self.enable_evasion = enable_evasion and self.config.enable_evasion
        
        self._stats = ClientStats()
        self._client: Optional[httpx.AsyncClient] = None
        self._evasion_pipeline = None
    
    async def __aenter__(self) -> "Client":
        from src.http.advanced_transport import AdvancedEvasionTransport, BrowserProfile
        
        # Select profile based on config
        profile_map = {
            "chrome120": BrowserProfile.CHROME_120,
            "firefox120": BrowserProfile.FIREFOX_120
        }
        profile = profile_map.get(self.config.tls_fingerprint, BrowserProfile.CHROME_120)
        
        transport = AdvancedEvasionTransport(profile=profile)
        
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(self.config.timeout),
            follow_redirects=True,
            verify=self.config.verify_ssl,
            headers=self._default_headers(),
            proxy=self.config.proxy,
        )
        return self
    
    async def __aexit__(self, *args) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None
    
    def _default_headers(self) -> Dict[str, str]:
        headers = {
            "User-Agent": self.config.user_agent,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Connection": "keep-alive",
        }
        headers.update(self.config.custom_headers)
        
        if self.config.auth_header:
            key, val = self.config.auth_header.split(":", 1)
            headers[key.strip()] = val.strip()
        
        if self.config.auth_cookie:
            headers["Cookie"] = self.config.auth_cookie
        
        return headers
    
    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict] = None,
        data: Optional[Union[Dict, str, bytes]] = None,
        json: Optional[Dict] = None,
        headers: Optional[Dict] = None,
        vuln_type: str = "generic",
        use_evasion: Optional[bool] = None,
        **kwargs,
    ) -> Response:
        """Execute HTTP request."""
        if not self._client:
            raise RuntimeError("Client not initialized")
        
        should_evade = use_evasion if use_evasion is not None else self.enable_evasion
        rate_wait = await self.rate_limiter.acquire()
        
        start = time.time()
        retries = 0
        last_error = None
        
        for attempt in range(self.config.max_retries + 1):
            try:
                if should_evade:
                    response = await self._evasion_request(
                        method, url, params, data, json, headers, vuln_type
                    )
                else:
                    response = await self._direct_request(
                        method, url, params, data, json, headers, **kwargs
                    )
                
                await self.rate_limiter.record_response(response.status_code)
                self._update_stats(True, (time.time()-start)*1000, retries, rate_wait, should_evade)
                return response
                
            except (httpx.TimeoutException, httpx.ConnectError) as e:
                last_error = e
                retries += 1
                if attempt < self.config.max_retries:
                    await asyncio.sleep(min(30, 2 ** attempt))
            except Exception as e:
                last_error = e
                break
        
        self._update_stats(False, (time.time()-start)*1000, retries, rate_wait, should_evade)
        return Response.error_response(url, method, str(last_error))
    
    async def _direct_request(
        self, method: str, url: str,
        params: Optional[Dict], data: Any, json: Optional[Dict],
        headers: Optional[Dict], **kwargs
    ) -> Response:
        kw = {}
        if params: kw["params"] = params
        if data: kw["data"] = data
        if json: kw["json"] = json
        if headers: kw["headers"] = headers
        kw.update(kwargs)
        
        resp = await self._client.request(method, url, **kw)
        return Response.from_httpx(resp)
    
    async def _evasion_request(
        self, method: str, url: str,
        params: Optional[Dict], data: Any, json: Optional[Dict],
        headers: Optional[Dict], vuln_type: str
    ) -> Response:
        if self._evasion_pipeline is None:
            try:
                from src.evasion.pipeline import EvasionPipeline
                self._evasion_pipeline = EvasionPipeline(
                    self._client, enable_waf_detection=True
                )
            except ImportError as e:
                logger.error(f"[Client] Evasion initialization failure: {e}")
                return await self._direct_request(method, url, params, data, json, headers)
        
        payload = ""
        if params:
            payload = str(list(params.values())[0])
        elif data and isinstance(data, dict):
            payload = str(list(data.values())[0])
        
        try:
            result = await self._evasion_pipeline.execute_scan(
                url=url, payload=payload, vuln_type=vuln_type
            )
            # Map EvasionResult to Response (Professional implementation)
            headers = headers or {}
            headers["X-Evasion-Strategy"] = result.strategy
            headers["X-WAF-Detected"] = result.waf_type
            
            return await self._direct_request(
                method, url, params, data, json, headers=headers
            )
        except Exception:
            return await self._direct_request(method, url, params, data, json, headers)
    
    def _update_stats(self, ok: bool, ms: float, retries: int, wait: float, evasion: bool):
        self._stats.total_requests += 1
        self._stats.total_elapsed_ms += ms
        self._stats.total_retries += retries
        self._stats.rate_limit_waits += wait
        if ok:
            self._stats.successful_requests += 1
        else:
            self._stats.failed_requests += 1
        if evasion:
            self._stats.evasion_requests += 1
    
    # Convenience methods
    async def get(self, url: str, **kw) -> Response:
        return await self.request("GET", url, **kw)
    
    async def post(self, url: str, **kw) -> Response:
        return await self.request("POST", url, **kw)
    
    async def put(self, url: str, **kw) -> Response:
        return await self.request("PUT", url, **kw)
    
    async def delete(self, url: str, **kw) -> Response:
        return await self.request("DELETE", url, **kw)
    
    def get_stats(self) -> Dict:
        return {
            "total": self._stats.total_requests,
            "success": self._stats.successful_requests,
            "failed": self._stats.failed_requests,
            "success_rate": f"{self._stats.success_rate:.1f}%",
            "avg_latency_ms": f"{self._stats.avg_latency_ms:.1f}",
        }


async def create_client(config: Optional[ScannerConfig] = None, **kw) -> Client:
    """Create and initialize client."""
    client = Client(config, **kw)
    await client.__aenter__()
    return client


__all__ = ["Client", "Response", "ClientStats", "create_client"]
