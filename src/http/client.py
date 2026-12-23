"""
V-8 Scanner - HTTP Client (Refactored)

Single clean httpx transport seam (ready for future curl_cffi backend).
No dead evasion theater, proper retries, rate limiting inside retry loop.
"""

import asyncio
import logging
import time
from typing import Any, Dict, Optional, Union

import httpx

from src.core.config import ScannerConfig
from src.core.rate_limiter import RateLimiter
from src.http.response import Response, ClientStats

logger = logging.getLogger(__name__)


class Client:
    """
    HTTP Client - Single Point of Entry.

    Features:
    - Honest httpx.AsyncHTTPTransport respecting verify_ssl, proxy, and limits
    - Rate limiting acquired per attempt inside the retry loop
    - Safe retries on transient network errors
    - Metrics collection
    """

    def __init__(
        self,
        config: Optional[ScannerConfig] = None,
        rate_limiter: Optional[RateLimiter] = None,
        enable_evasion: bool = True,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.config = config or ScannerConfig()
        if rate_limiter is not None:
            self.rate_limiter = rate_limiter
        else:
            rps = max(0.05, float(getattr(self.config, "requests_per_second", 10.0)))
            self.rate_limiter = RateLimiter(
                initial_rate=rps,
                min_rate=min(float(getattr(self.config, "rate_limit_min", 1.0)), rps),
                max_rate=max(float(getattr(self.config, "rate_limit_max", 50.0)), rps),
                jitter=float(getattr(self.config, "rate_limit_jitter", 0.1)),
            )
        self.enable_evasion = bool(enable_evasion and getattr(self.config, "enable_evasion", True))
        self._custom_transport = transport

        self._stats = ClientStats()
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self) -> "Client":
        if self._custom_transport is not None:
            transport = self._custom_transport
        else:
            max_conn = max(10, int(getattr(self.config, "concurrency", 20)) * 2)
            limits = httpx.Limits(
                max_connections=max_conn,
                max_keepalive_connections=max(5, max_conn // 2),
            )
            transport = httpx.AsyncHTTPTransport(
                verify=self.config.verify_ssl,
                proxy=self.config.proxy,
                limits=limits,
            )

        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(self.config.timeout),
            follow_redirects=True,
            headers=self._default_headers(),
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
            if ":" in self.config.auth_header:
                key, val = self.config.auth_header.split(":", 1)
                headers[key.strip()] = val.strip()
            else:
                logger.warning("[Client] Ignoring malformed auth_header (missing ':')")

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
        """Execute HTTP request with per-attempt rate limiting and safe retries."""
        if not self._client:
            raise RuntimeError("Client not initialized")

        start = time.time()
        last_error = None
        total_wait = 0.0
        attempt = 0

        max_retries = max(0, int(getattr(self.config, "max_retries", 3)))

        for attempt in range(max_retries + 1):
            # Acquire rate-limit token on EVERY attempt (including retries)
            total_wait += await self.rate_limiter.acquire()
            try:
                response = await self._direct_request(
                    method, url, params, data, json, headers, **kwargs
                )
                await self.rate_limiter.record_response(response.status_code)
                self._update_stats(True, (time.time() - start) * 1000, attempt, total_wait, False)
                return response

            except (
                httpx.TimeoutException,
                httpx.ConnectError,
                httpx.NetworkError,
                httpx.RemoteProtocolError,
            ) as e:
                last_error = e
                if attempt < max_retries:
                    await asyncio.sleep(min(30, 2 ** attempt))
            except Exception as e:
                last_error = e
                break

        self._update_stats(False, (time.time() - start) * 1000, attempt, total_wait, False)
        return Response.error_response(url, method, str(last_error))

    async def _direct_request(
        self,
        method: str,
        url: str,
        params: Optional[Dict],
        data: Any,
        json: Optional[Dict],
        headers: Optional[Dict],
        **kwargs,
    ) -> Response:
        kw: Dict[str, Any] = {}
        if params is not None:
            kw["params"] = params
        if data is not None:
            kw["data"] = data
        if json is not None:
            kw["json"] = json
        if headers is not None:
            kw["headers"] = dict(headers)
        kw.update(kwargs)

        resp = await self._client.request(method, url, **kw)
        return Response.from_httpx(resp)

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
