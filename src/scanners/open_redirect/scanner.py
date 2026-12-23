import asyncio
import logging
from typing import Optional

import httpx

from src.core.scanner_base import BaseScanner
from src.utils.http_utils import get_headers, resilient_request
from src.utils.url_utils import ensure_url_protocol

logger = logging.getLogger(__name__)

OPEN_REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "///evil.com",
    "http://evil.com",
    "https://google.com@evil.com",
    "///\\evil.com",
    "http://127.0.0.1",
    "http://localhost",
    "http://0.0.0.0",
    "http://[::1]",
    # ... Add more PayloadAllTheThings ...
]


class OpenRedirectScanner(BaseScanner):

    def __init__(self, config=None, client=None):
        super().__init__(config, client)
        self.session_manager = None
        if config and (getattr(config, 'auth_header', None) or getattr(config, 'auth_cookie', None)):
            try:
                from src.services.session_manager import SessionManager
                self.session_manager = SessionManager()
            except ImportError:
                pass
        self.findings = []

    async def scan(self, url, param_list=None):
        logger.debug(f"[OpenRedirect] Testing {url} with params: {param_list}")
        url = ensure_url_protocol(url)
        params_to_test = param_list or ["next", "url", "redirect", "dest", "continue"]
        for param in params_to_test:
            for payload in OPEN_REDIRECT_PAYLOADS:
                await self._test_request(url, param, payload, method="GET")
                await self._test_request(url, param, payload, method="POST")
                await self._test_request(
                    url, param, payload, method="POST", json_mode=True
                )
        return self.findings

    async def test(self, url, param_list=None):
        return await self.scan(url, param_list)

    async def _test_request(
        self,
        url: str,
        param: str,
        payload: str,
        method: str = "GET",
        json_mode: bool = False,
    ) -> None:
        if not hasattr(self, "_disallowed_methods"):
            self._disallowed_methods = set()
        if (url, method) in self._disallowed_methods:
            return
        headers = get_headers(session_manager=self.session_manager, deterministic=True)
        attempts = max(1, int(getattr(self.config, "max_retries", 3)))
        params = {param: payload}
        data: Optional[dict] = None
        json_data: Optional[dict] = None
        if json_mode:
            json_data = {param: payload}
        elif method == "POST":
            data = {param: payload}
        try:
            logger.debug(
                f"[OpenRedirect] Trying {method} {url} param={param} payload={payload} json={json_mode}"
            )
            request_kwargs = {
                "headers": headers,
                "follow_redirects": True,
            }
            if method == "GET":
                request_kwargs["params"] = params
            elif method == "POST":
                request_kwargs["params"] = None if json_mode else params
                request_kwargs["data"] = data
                request_kwargs["json"] = json_data
            else:
                return
            r = await resilient_request(
                self.client,
                method,
                url,
                attempts=attempts,
                log=logger,
                **request_kwargs,
            )
            logger.debug(
                f"[OpenRedirect] Got response: status={r.status_code} final_url={str(r.url)}"
            )
            if r and r.status_code == 405:
                self._disallowed_methods.add((url, method))
                return
            
            # 🔥 FIX: Only report if there's an ACTUAL redirect to evil domain
            # Not just URL parameter reflection
            from urllib.parse import urlparse
            
            original_host = urlparse(url).netloc.lower()
            final_host = urlparse(str(r.url)).netloc.lower() if r.url else ""
            
            # Check if we actually redirected to a DIFFERENT host
            is_actual_redirect = (
                r.status_code in [301, 302, 303, 307, 308] or  # Redirect status
                final_host != original_host  # Final URL is different host
            )
            
            # Only report if it's a real redirect AND the evil domain is in final URL
            if (r and 
                r.status_code not in [403, 401] and 
                is_actual_redirect and 
                self._looks_like_redirect(str(r.url), payload)):
                await self.log_result(
                    section="open_redirect",
                    url=url,
                    param=param,
                    payload=payload,
                    evidence=str(r.url),
                    method=method,
                    severity="Medium",
                    extra_fields={"json_mode": json_mode},
                )
        except httpx.RequestError as e:
            logger.error(
                f"[OpenRedirect][ERROR] Request failed for {url} param={param} payload={payload}: {e}"
            )
        except Exception as e:
            logger.error(
                f"[OpenRedirect][ERROR] Unexpected exception in _test_request for {url} param={param} payload={payload}: {e}"
            )

    async def _exploit_poc(self, url, param, payload, method, headers, json_mode):
        # PoC: Confirm actual redirection
        poc = payload
        params = {param: poc}
        data: Optional[dict] = None
        json_data: Optional[dict] = None
        if json_mode:
            json_data = {param: poc}
        elif method == "POST":
            data = {param: poc}
        attempts = max(1, int(getattr(self.config, "max_retries", 3)))
        try:
            request_kwargs = {
                "headers": headers,
                "follow_redirects": False,
            }
            if method == "GET":
                request_kwargs["params"] = params
            elif method == "POST":
                request_kwargs["params"] = None if json_mode else params
                request_kwargs["data"] = data
                request_kwargs["json"] = json_data
            else:
                return
            r = await resilient_request(
                self.client,
                method,
                url,
                attempts=attempts,
                log=logger,
                **request_kwargs,
            )
            location = r.headers.get("Location", "")
            if (
                r
                and (r.status_code in [301, 302, 303, 307, 308])
                and any(
                    evil in location for evil in ["evil.com", "127.0.0.1", "localhost"]
                )
            ):
                logger.warning(
                    f"[OpenRedirect][CONFIRMED][POC] Redirected to: {location} from {url}"
                )
                await self.log_result(
                    section="open_redirect",
                    url=url,
                    param=param,
                    payload=payload,
                    evidence=f"Redirected to: {location}",
                    severity="Medium",
                    confirmed=True,
                    method=method,
                    extra_fields={"json_mode": json_mode},
                )
        except httpx.RequestError as e:
            logger.error(
                f"[OpenRedirect] POC HTTP request failed for {url} with POC {payload}: {e}"
            )
        except Exception as e:
            logger.error(
                f"[OpenRedirect] An unexpected error occurred during POC for {url} with POC {payload}: {e}"
            )

    def _looks_like_redirect(self, final_url: str, payload: str) -> bool:
        try:
            low = final_url.lower()
            suspects = ["evil.com", "127.0.0.1", "localhost"]
            return any(s in low for s in suspects) or (
                payload.replace("\\", "").strip("/").lower() in low
            )
        except Exception:
            return False
