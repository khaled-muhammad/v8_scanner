import asyncio
import logging
from typing import Dict, Optional, Tuple

import httpx

from src.core.scanner_base import BaseScanner
from src.utils.http_utils import get_headers
from src.utils.url_utils import ensure_url_protocol

logger = logging.getLogger(__name__)

IDOR_PAYLOADS = [str(i) for i in range(1, 20)] + [
    "100",
    "999",
    "admin",
    "test",
    "guest",
]


class IDORScanner(BaseScanner):
    def __init__(self, config=None, client=None):
        super().__init__(config, client)
        self.session_manager = None  # TODO: Integrate session manager
        self.findings = []
        self._baseline_responses: Dict[Tuple[str, str, str], str] = {}
        # 🔥 Deduplication - prevent duplicate findings for same URL+param
        self._detected_combinations: set = set()

    def reset_state(self) -> None:
        super().reset_state()
        self._baseline_responses.clear()
        self._detected_combinations.clear()  # 🔥 Also reset dedup

    async def scan(self, url, param_list=None):
        logger.debug(f"[IDOR] Testing {url} with params: {param_list}")
        url = ensure_url_protocol(url)
        params_to_test = param_list or ["id", "user", "account", "uid", "profile"]
        for param in params_to_test:
            for payload in IDOR_PAYLOADS:
                await self._test_request(url, param, payload, method="GET")
                await self._test_request(url, param, payload, method="POST")
                await self._test_request(
                    url, param, payload, method="POST", json_mode=True
                )
        return self.findings

    async def _test_request(self, url, param, payload, method="GET", json_mode=False):
        headers = get_headers(session_manager=self.session_manager, deterministic=True)
        params = {param: payload}
        data: Optional[dict] = None
        json_data: Optional[dict] = None
        if json_mode:
            json_data = {param: payload}
        elif method == "POST":
            data = {param: payload}
        try:
            logger.debug(
                f"[IDOR] Trying {method} {url} param={param} payload={payload} json={json_mode}"
            )
            r: Optional[httpx.Response] = None
            if not json_mode and method in {"GET", "POST"}:
                r = await self._cached_request(url, param, payload, method=method)

            if r is None:
                if method == "GET":
                    r = await self.client.get(url, params=params, headers=headers)
                elif method == "POST":
                    r = await self.client.post(
                        url,
                        params=None if json_mode else params,
                        data=data,
                        json=json_data,
                        headers=headers,
                    )
                else:
                    return
            logger.debug(
                f"[IDOR] Got response: status={r.status_code} length={len(r.text)}"
            )
            if r:
                # 🔥 FIX: Skip error responses (4xx, 5xx) - they cause false positives
                if r.status_code >= 400:
                    logger.debug(f"[IDOR] Skipping error response {r.status_code}")
                    return
                
                # Enhanced IDOR Detection Logic
                confidence_score = 0
                evidence_parts = []

                # 1) JSON response with user data patterns
                try:
                    import json as json_lib

                    if (
                        r.headers.get("content-type", "")
                        .lower()
                        .startswith("application/json")
                    ):
                        json_data = json_lib.loads(r.text)
                        user_fields = [
                            "id",
                            "user_id",
                            "username",
                            "email",
                            "name",
                            "profile",
                            "account",
                        ]
                        if any(
                            field in str(json_data).lower() for field in user_fields
                        ):
                            confidence_score += 40
                            evidence_parts.append("JSON_USER_DATA_DETECTED")
                except json_lib.JSONDecodeError as e:
                    logger.debug(f"[IDOR] Failed to decode JSON for {url}: {e}")
                    # Continue processing, as not all responses are JSON or valid JSON
                except Exception as e:
                    logger.error(f"[IDOR] Unexpected error during JSON parsing for {url}: {e}", exc_info=True)
                    # Continue processing, as not all responses are JSON or valid JSON

                # 2) Different response for different IDs
                baseline = self._baseline_responses.get((url, param, method))
                if baseline and baseline != r.text:
                    confidence_score += 35
                    evidence_parts.append("DIFFERENT_RESPONSE_PER_ID")

                self._baseline_responses[(url, param, method)] = r.text

                # 3) Specific user data indicators
                user_indicators = [
                    r'"id"\s*:\s*\d+',
                    r'"user_id"\s*:\s*\d+',
                    r'"username"\s*:\s*"[^"]+',
                    r'"email"\s*:\s*"[^@]+@[^"]+',
                    r'"name"\s*:\s*"[^"]+',
                    r"<user>",
                    r"<profile>",
                    r"<account>",
                ]

                import re

                for pattern in user_indicators:
                    if re.search(pattern, r.text, re.IGNORECASE):
                        confidence_score += 25
                        evidence_parts.append("USER_DATA_PATTERN_DETECTED")
                        break

                # 4) Authorization bypass indicators
                if r.status_code == 200 and any(
                    auth_indicator in r.text.lower()
                    for auth_indicator in ["unauthorized", "forbidden", "access denied"]
                ):
                    confidence_score += 30
                    evidence_parts.append("AUTHORIZATION_BYPASS_DETECTED")

                # 5) Database record structure
                db_indicators = [
                    "SELECT",
                    "FROM",
                    "WHERE",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                ]
                if any(db in r.text.upper() for db in db_indicators):
                    confidence_score += 20
                    evidence_parts.append("DATABASE_STRUCTURE_EXPOSED")

                # 6) Admin/privileged data access
                admin_indicators = [
                    "admin",
                    "administrator",
                    "root",
                    "superuser",
                    "privilege",
                ]
                if any(admin in r.text.lower() for admin in admin_indicators):
                    confidence_score += 45
                    evidence_parts.append("PRIVILEGED_DATA_ACCESS")

                # Only report if confidence is high enough
                if confidence_score >= 35:  # Minimum threshold for IDOR
                    severity = (
                        "High"
                        if confidence_score >= 60
                        else "Medium" if confidence_score >= 45 else "Low"
                    )
                    evidence = (
                        f"Confidence: {confidence_score}% | "
                        + " | ".join(evidence_parts)
                        + f" | Response: {r.text[:200]}"
                    )

                    # 🔥 DEDUPLICATION: Only log if not already detected for this URL+param
                    dedup_key = f"{url}:{param}"
                    if dedup_key in self._detected_combinations:
                        return  # Skip duplicate logging
                    self._detected_combinations.add(dedup_key)

                    finding = await self.log_result(
                        section="idor",
                        url=url,
                        param=param,
                        payload=payload,
                        evidence=evidence,
                        method=method,
                        severity=severity,
                        confirmed=False,
                        extra={
                            "confidence_score": confidence_score,
                            "evidence_parts": evidence_parts,
                        },
                        extra_fields={"json_mode": json_mode},
                    )

                    # Run PoC for high-confidence findings
                    if confidence_score >= 50:
                        try:
                            await self._exploit_poc(
                                url, param, method, headers, json_mode, finding
                            )
                        except Exception as e:
                            logger.debug(f"[IDOR] PoC failed: {e}")
                    return
        except httpx.RequestError as e:
            logger.error(
                f"[IDOR][ERROR] Request failed for {url} param={param} payload={payload}: {e}"
            )
        except Exception as e:
            logger.error(
                f"[IDOR][ERROR] Unexpected exception in _test_request for {url} param={param} payload={payload}: {e}"
            )

    async def _exploit_poc(
        self,
        url,
        param,
        method,
        headers,
        json_mode,
        finding_ref: Optional[dict] = None,
    ) -> None:
        # PoC: Test different user IDs and confirm data difference
        test_ids = ["1", "2", "3", "4", "100", "999", "admin", "guest"]
        responses = []
        for test_id in test_ids:
            params = {param: test_id}
            data: Optional[dict] = None
            json_data: Optional[dict] = None
            if json_mode:
                json_data = {param: test_id}
            elif method == "POST":
                data = {param: test_id}
            try:
                if method == "GET":
                    r = await self.client.get(url, params=params, headers=headers)
                elif method == "POST":
                    r = await self.client.post(
                        url,
                        params=None if json_mode else params,
                        data=data,
                        json=json_data,
                        headers=headers,
                    )
                else:
                    continue
                if r:
                    responses.append((test_id, r.text))
            except httpx.RequestError as e:
                logger.error(
                    f"[IDOR] POC HTTP request failed for {url} with ID {test_id}: {e}"
                )
            except Exception as e:
                logger.error(
                    f"[IDOR] An unexpected error occurred during POC for {url} with ID {test_id}: {e}"
                )

        unique_responses = set([resp[1][:100] for resp in responses])
        if len(unique_responses) > 1:
            logger.warning(
                f"[IDOR][CONFIRMED][POC] Different user data returned for different IDs at {url}"
            )
            if finding_ref is not None:
                finding_ref["confirmed"] = True

    def _looks_like_idor(self, response_text: str) -> bool:
        try:
            import re as _re

            indicators = [
                r"\buser(id)?\b\s*[:=]",
                r"\bemail\b\s*[:=]",
                r"\baccount\b\s*[:=]",
                r"\bprofile\b\s*[:=]",
                r"\busername\b\s*[:=]",
            ]
            for pat in indicators:
                if _re.search(pat, response_text, _re.IGNORECASE):
                    return True
            return False
        except Exception:
            return False
