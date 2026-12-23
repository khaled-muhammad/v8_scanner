import asyncio
import logging
from typing import Optional

import httpx

from src.core.scanner_base import BaseScanner
from src.utils.url_utils import ensure_url_protocol

logger = logging.getLogger(__name__)


class CSRFScanner(BaseScanner):
    def __init__(self, config=None, client=None):
        super().__init__(config, client)
        self.session_manager = None
        if config and (getattr(config, 'auth_header', None) or getattr(config, 'auth_cookie', None)):
            try:
                from src.services.session_manager import SessionManager
                self.session_manager = SessionManager()
            except ImportError:
                pass
        self.findings = [] # Initialize findings list

    async def scan(self, url, param_list=None):
        logger.debug(f"[CSRF] Testing {url} with params: {param_list}")
        url = ensure_url_protocol(url)
        from urllib.parse import urlparse
        path_lower = urlparse(url).path.lower().rstrip("/")
        # Exclude unauthenticated auth/registration forms from naive CSRF warnings
        if path_lower in ("/login", "/signin", "/register", "/signup", "/logout"):
            return self.findings
        # Only inspect GET for HTML forms — do NOT fire blind POSTs at unknown/404 endpoints
        for method in ["GET"]:
            try:
                from src.utils.http_utils import resilient_request
                
                logger.debug(f"[CSRF] Trying {method} {url}")
                headers = self.session_manager.headers if self.session_manager else None
                
                # Use resilient_request for robust handling (including decompression fixes)
                r = await resilient_request(
                    self.client,
                    method,
                    url,
                    headers=headers,
                    follow_redirects=True
                )
             
                if r:
                    logger.debug(
                        f"[CSRF] Got response: status={r.status_code} length={len(r.text)}"
                    )
                if r and 200 <= r.status_code < 300:
                    # Enhanced CSRF Detection Logic
                    confidence_score = 0
                    evidence_parts = []

                    # 1) Check for CSRF token absence in state-changing POST forms only (ignore GET search/nav forms)
                    import re
                    if re.search(r'<form[^>]*\bmethod\s*=\s*["\']?post["\']?', r.text, re.IGNORECASE):
                        csrf_tokens_found = []
                        csrf_patterns = [
                            r'name=["\']?csrf[_-]?token["\']?',
                            r'name=["\']?_token["\']?',
                            r'name=["\']?authenticity_token["\']?',
                            r'name=["\']?__RequestVerificationToken["\']?',
                            r"csrf[_-]?token",
                            r"_token",
                            r"authenticity_token",
                        ]

                        import re

                        for pattern in csrf_patterns:
                            if re.search(pattern, r.text, re.IGNORECASE):
                                csrf_tokens_found.append(pattern)

                        if not csrf_tokens_found:
                            confidence_score += 40
                            evidence_parts.append("NO_CSRF_TOKEN_IN_FORM")

                        # 2) Check for SameSite cookie attribute
                        set_cookie_headers = (
                            r.headers.get_list("set-cookie")
                            if hasattr(r.headers, "get_list")
                            else [r.headers.get("set-cookie", "")]
                        )
                        samesite_found = False
                        for cookie in set_cookie_headers:
                            if cookie and "samesite" in cookie.lower():
                                samesite_found = True
                                break

                        if not samesite_found:
                            confidence_score += 25
                            evidence_parts.append("NO_SAMESITE_COOKIE")

                        # 3) Check for Referer validation
                        if method == "POST" and r.status_code == 200:
                            confidence_score += 20
                            evidence_parts.append("POST_WITHOUT_REFERER_CHECK")

                        # 4) Check for state-changing operations
                        state_changing_indicators = [
                            "delete",
                            "update",
                            "create",
                            "modify",
                            "change",
                            "transfer",
                            "payment",
                        ]
                        if any(
                            indicator in r.text.lower()
                            for indicator in state_changing_indicators
                        ):
                            confidence_score += 30
                            evidence_parts.append("STATE_CHANGING_OPERATION")

                        # Only report if confidence is high enough
                        if confidence_score >= 35:  # Minimum threshold for CSRF
                            severity = "Medium" if confidence_score >= 60 else "Low"
                            evidence = (
                                f"Confidence: {confidence_score}% | "
                                + " | ".join(evidence_parts)
                                + f" | Forms found: {r.text.lower().count('<form')}"
                            )
                            # Create finding
                            finding = await self.log_result(
                                section="csrf",
                                url=url,
                                param=param_list,
                                payload="CSRF Probe",
                                evidence=evidence,
                                method=method,
                                severity=severity,
                                confirmed=False,
                                extra={"confidence_score": confidence_score},
                            )

                            logger.warning(
                                f"[CSRF] CSRF vulnerability detected (confidence: {confidence_score}%) for {url}"
                            )

                            # Do NOT fire live state-mutating POST PoCs unless explicitly opted in
                            if confidence_score >= 50 and getattr(self.config, "enable_active_csrf_poc", False):
                                await self._exploit_poc(url, method, finding)
                            # Continue checking other methods instead of returning early
            except httpx.RequestError as e:
                logger.error(f"[CSRF] HTTP request failed for {url}: {e}")
            except Exception as e:
                logger.error(f"[CSRF] Exception in test: {e}")
        return self.findings

    async def test(self, url, params=None):
        result = await self.scan(url, params)
        return bool(result)

    async def _exploit_poc(
        self,
        url: str,
        method: str,
        finding_ref: Optional[dict] = None,
    ) -> None:
        # PoC: Attempt to send a POST request without a token and check for success (initially)
        try:
            headers = self.session_manager.headers if self.session_manager else None
            if method == "POST":
                r = await self.client.post(
                    url,
                    data={"test": "csrf_poc"},
                    follow_redirects=True,
                    headers=headers,
                )
                if r and ("success" in r.text.lower() or r.status_code in [200, 201]):
                    logger.warning(
                        f"[CSRF][CONFIRMED][POC] POST without CSRF token succeeded for {url}"
                    )
                    if finding_ref is not None:
                        finding_ref["confirmed"] = True
                        self.findings = [
                            finding if finding != finding_ref else finding_ref
                            for finding in self.findings
                        ]
        except httpx.RequestError as e:
            logger.error(f"[CSRF] POC HTTP request failed for {url}: {e}")
        except Exception as e:
            logger.error(
                f"[CSRF] An unexpected error occurred during POC for {url}: {e}"
            )
