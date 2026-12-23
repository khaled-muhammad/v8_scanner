"""
V-8 IDOR Scanner — Insecure Direct Object Reference Detection.

Methodology:
1. Establish a BASELINE response (no ID param, or with a known-good ID)
2. Send requests with DIFFERENT IDs and compare responses
3. Only flag when:
   - The param is NOT ignored (response changes based on ID value)
   - Different IDs return different content (data belonging to different users)
   - OR an unauthorized ID returns data that should be restricted

This eliminates false positives from pages that ignore unknown query params.
"""

import asyncio
import hashlib
import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

from src.core.scanner_base import BaseScanner
from src.utils.http_utils import get_headers
from src.utils.url_utils import ensure_url_protocol

logger = logging.getLogger(__name__)

# Params commonly vulnerable to IDOR
IDOR_PARAMS = ["id", "user_id", "uid", "account_id", "profile_id", "order_id", "doc_id", "file_id"]

# Test IDs: sequential + boundary
TEST_IDS = ["1", "2", "3", "100", "999"]


class IDORScanner(BaseScanner):
    def __init__(self, config=None, client=None):
        super().__init__(config, client)
        self.session_manager = None
        if config and (getattr(config, 'auth_header', None) or getattr(config, 'auth_cookie', None)):
            try:
                from src.services.session_manager import SessionManager
                self.session_manager = SessionManager()
            except ImportError:
                pass
        self._reported: Set[str] = set()

    def reset_state(self) -> None:
        super().reset_state()
        self._reported.clear()

    async def scan(self, url, param_list=None, **kwargs):
        url = ensure_url_protocol(url)
        logger.debug(f"[IDOR] Scanning {url}")

        # ── Strategy A: Path parameter IDOR (e.g. /api/profile/1) ──
        await self._test_path_idor(url)

        # ── Strategy B: Query parameter IDOR (e.g. ?id=1) ──
        # Step 1: Get baseline — the page WITHOUT any IDOR param
        baseline_hash, baseline_len, baseline_status = await self._get_response_signature(url)
        if baseline_status is None:
            return self.findings  # Target unreachable

        # Step 2: Only test ID-like query params actually present in the URL
        from urllib.parse import urlparse as _urlparse, parse_qs as _parse_qs
        existing_qparams = list(_parse_qs(_urlparse(url).query).keys())
        id_like = [
            p for p in existing_qparams
            if p.lower() in ("id", "uid", "uuid", "user", "account", "profile", "record", "order", "doc", "item")
            or p.lower().endswith("_id")
            or p.lower().endswith("id")
        ]
        params_to_test = param_list if param_list else id_like
        if not params_to_test:
            return self.findings
        reactive_params: List[Tuple[str, str]] = []  # (param, method)

        for param in params_to_test:
            for method in ("GET",):
                resp_hash, resp_len, resp_status = await self._get_response_signature(
                    url, param=param, value="1", method=method
                )
                if resp_hash is None:
                    continue

                if resp_hash == baseline_hash:
                    logger.debug(f"[IDOR] {param} ignored by {url} (identical response)")
                    continue

                if resp_status and resp_status >= 400:
                    continue

                reactive_params.append((param, method))

        if not reactive_params:
            logger.debug(f"[IDOR] No reactive query params found at {url}")
            return self.findings

        for param, method in reactive_params:
            await self._test_idor(url, param, method)

        return self.findings

    async def _test_path_idor(self, url: str) -> None:
        """Test for IDOR via path parameters (e.g. /api/profile/1 → /api/profile/2)."""
        from urllib.parse import urlparse

        parsed = urlparse(url)
        path = parsed.path.rstrip('/')
        segments = path.split('/')

        if not segments:
            return

        last_seg = segments[-1]

        # Only test if the last segment is a numeric ID
        if not last_seg.isdigit():
            return

        # Build base URL without the ID
        base_path = '/'.join(segments[:-1])
        base_url = f"{parsed.scheme}://{parsed.netloc}{base_path}"

        # Normalize dedup key to the base path pattern (not the trailing numeric ID)
        # and claim it BEFORE launching async probes to avoid concurrent duplicate scans.
        dedup_key = f"path_idor:{base_path}"
        if dedup_key in self._reported:
            return
        self._reported.add(dedup_key)

        logger.info(f"[IDOR] Testing path parameter: {url} (ID={last_seg})")

        # Test with multiple IDs
        path_test_ids = ["1", "2", "3", "100", "999"]
        responses: Dict[str, Tuple[Optional[str], int, Optional[int]]] = {}

        for test_id in path_test_ids:
            test_url = f"{base_url}/{test_id}"
            sig = await self._get_response_signature(test_url)
            # Only consider valid 2xx responses — ignore 404/403/401/302/5xx/0
            if sig[0] is not None and sig[2] is not None and 200 <= sig[2] < 300:
                responses[test_id] = sig
            await asyncio.sleep(0.05)

        if len(responses) < 2:
            # Roll back claim if we didn't find >=2 valid 2xx responses
            self._reported.discard(dedup_key)
            return

        # Analyze ONLY 2xx responses
        unique_hashes = set(r[0] for r in responses.values())
        statuses = set(r[2] for r in responses.values())
        lengths = [r[1] for r in responses.values()]

        # Repeatability sanity check: if re-fetching the same ID produces a
        # different hash, the page contains dynamic noise (timestamps/request IDs).
        first_id = next(iter(responses.keys()))
        repeat_sig = await self._get_response_signature(f"{base_url}/{first_id}")
        if repeat_sig[0] is not None and repeat_sig[0] != responses[first_id][0]:
            logger.debug(f"[IDOR] Skipping {base_url}/{{ID}} — non-deterministic response for same ID")
            return

        confidence = 0
        evidence_parts = []

        # Different content for different IDs
        if len(unique_hashes) > 1:
            confidence += 50
            evidence_parts.append("DIFFERENT_CONTENT_PER_ID")
            max_diff = max(lengths) - min(lengths)
            if max_diff > 100:
                confidence += 20
                evidence_parts.append(f"SIGNIFICANT_LENGTH_VARIATION({max_diff}b)")

        # Check for sensitive data in first valid response
        for test_id in path_test_ids:
            if test_id in responses and responses[test_id][2] == 200:
                full_resp = await self._fetch_full_response_direct(f"{base_url}/{test_id}")
                if full_resp and full_resp.text:
                    body = full_resp.text
                    ct = full_resp.headers.get("content-type", "").lower() if full_resp.headers else ""
                    if "application/json" in ct:
                        confidence += 20
                        evidence_parts.append("JSON_API_ENDPOINT")
                        sensitive = ['"password"', '"hash"', '"secret"', '"ssn"', '"credit_card"', '"api_key"']
                        if any(f in body.lower() for f in sensitive):
                            confidence += 30
                            evidence_parts.append("SENSITIVE_DATA_EXPOSED")
                        user_patterns = [
                            r'"(?:email)"\s*:\s*"[^@]+@',
                            r'"(?:username|name)"\s*:\s*"[^"]+"',
                        ]
                        for pat in user_patterns:
                            if re.search(pat, body, re.I):
                                confidence += 15
                                evidence_parts.append("USER_DATA_FIELDS")
                                break
                break

        if confidence < 50:
            self._reported.discard(dedup_key)
            return
        severity = "critical" if confidence >= 90 else "high" if confidence >= 70 else "medium"

        # Build evidence
        id_results = []
        for tid in path_test_ids:
            if tid in responses:
                h, l, s = responses[tid]
                id_results.append(f"{base_url}/{tid} → status={s}, length={l}b")

        evidence_str = (
            f"Confidence: {confidence}% | "
            + " | ".join(evidence_parts)
            + f"\n\nPath IDOR — iterating IDs in: {base_url}/{{ID}}\n"
            + "\n".join(f"  {r}" for r in id_results)
        )

        await self.log_result(
            section="idor",
            url=url,
            param="path_id",
            payload=", ".join(path_test_ids),
            evidence=evidence_str,
            method="GET",
            severity=severity,
            confirmed=(confidence >= 80),
            description=f"Path parameter IDOR at {base_url}/{{ID}} — different IDs return different user data without authorization.",
            extra={
                "confidence_score": confidence,
                "evidence_parts": evidence_parts,
                "path_pattern": f"{base_url}/{{ID}}",
            },
        )

    async def _fetch_full_response_direct(self, url: str):
        """Fetch a URL directly (no param injection)."""
        try:
            headers = get_headers(session_manager=self.session_manager, deterministic=True)
            return await self.client.get(url, headers=headers)
        except Exception:
            return None

    async def _test_idor(self, url: str, param: str, method: str) -> None:
        """Test a single param for IDOR by comparing responses across IDs."""
        dedup_key = f"{url}:{param}:{method}"
        if dedup_key in self._reported:
            return

        responses: Dict[str, Tuple[str, int, int]] = {}  # id -> (hash, length, status)

        for test_id in TEST_IDS:
            sig = await self._get_response_signature(url, param=param, value=test_id, method=method)
            if sig[0] is not None:
                responses[test_id] = sig
            await asyncio.sleep(0.05)  # Rate limiting

        if len(responses) < 2:
            return

        # Analyze: do different IDs return different content?
        unique_hashes = set(r[0] for r in responses.values())
        unique_lengths = set(r[1] for r in responses.values())
        statuses = set(r[2] for r in responses.values())

        confidence = 0
        evidence_parts = []

        # STRONG signal: different IDs return different content bodies
        if len(unique_hashes) > 1:
            confidence += 50
            evidence_parts.append("DIFFERENT_CONTENT_PER_ID")

            # Even stronger: content varies significantly in length (not just CSRF tokens etc.)
            lengths = [r[1] for r in responses.values()]
            max_diff = max(lengths) - min(lengths)
            if max_diff > 100:
                confidence += 20
                evidence_parts.append(f"SIGNIFICANT_LENGTH_VARIATION({max_diff}b)")

        # STRONG signal: some IDs return 200, others return 404/403
        # (means the ID maps to real resources)
        if len(statuses) > 1 and 200 in statuses:
            confidence += 30
            evidence_parts.append(f"MIXED_STATUS_CODES({','.join(str(s) for s in sorted(statuses))})")

        # MODERATE signal: response contains JSON with user-like data
        # (check the first successful response)
        first_resp = None
        for test_id in TEST_IDS:
            if test_id in responses and responses[test_id][2] == 200:
                first_resp = await self._fetch_full_response(url, param, test_id, method)
                break

        if first_resp:
            body = first_resp.text
            content_type = first_resp.headers.get("content-type", "").lower()

            if "application/json" in content_type:
                # JSON API endpoint returning data — very likely IDOR target
                json_user_fields = [
                    r'"(?:user_?id|uid|account_?id)"\s*:\s*\d+',
                    r'"(?:email)"\s*:\s*"[^@]+@[^"]+',
                    r'"(?:username|name|first_name|last_name)"\s*:\s*"[^"]+"',
                    r'"(?:password|hash|token|secret|ssn|phone)"\s*:',
                ]
                for pattern in json_user_fields:
                    if re.search(pattern, body, re.IGNORECASE):
                        confidence += 25
                        evidence_parts.append("JSON_USER_DATA_FIELDS")
                        break

            # Check for sensitive data exposure (only in JSON/API responses)
            if "application/json" in content_type:
                sensitive_fields = ['"password"', '"hash"', '"token"', '"secret"', '"ssn"', '"credit_card"']
                if any(f in body.lower() for f in sensitive_fields):
                    confidence += 20
                    evidence_parts.append("SENSITIVE_DATA_EXPOSED")

        # Only report if genuinely confident
        if confidence < 50:
            logger.debug(f"[IDOR] {url} param={param} confidence={confidence}% (below threshold)")
            return

        self._reported.add(dedup_key)

        severity = "high" if confidence >= 80 else "medium" if confidence >= 60 else "low"

        # Build clear evidence string
        id_results = []
        for tid in TEST_IDS:
            if tid in responses:
                h, l, s = responses[tid]
                id_results.append(f"{param}={tid} → status={s}, length={l}b")

        evidence_str = (
            f"Confidence: {confidence}% | "
            + " | ".join(evidence_parts)
            + "\n\nResponse comparison:\n"
            + "\n".join(f"  {r}" for r in id_results)
        )

        await self.log_result(
            section="idor",
            url=url,
            param=param,
            payload=", ".join(TEST_IDS),
            evidence=evidence_str,
            method=method,
            severity=severity,
            confirmed=(confidence >= 80),
            description=f"Parameter '{param}' returns different content for different ID values, indicating direct object reference without authorization checks.",
            extra={
                "confidence_score": confidence,
                "evidence_parts": evidence_parts,
                "unique_responses": len(unique_hashes),
                "ids_tested": len(responses),
            },
        )

    async def _get_response_signature(
        self, url: str, param: str = None, value: str = None, method: str = "GET"
    ) -> Tuple[Optional[str], int, Optional[int]]:
        """
        Fetch a URL and return (content_hash, content_length, status_code).
        Returns (None, 0, None) on failure.
        """
        try:
            headers = get_headers(session_manager=self.session_manager, deterministic=True)
            params = {param: value} if param and value else None

            if method == "GET":
                r = await self.client.get(url, params=params, headers=headers)
            elif method == "POST":
                r = await self.client.post(url, data=params, headers=headers)
            else:
                return (None, 0, None)

            if r is None:
                return (None, 0, None)

            body = r.text or ""
            content_hash = hashlib.md5(body.encode()).hexdigest()
            return (content_hash, len(body), r.status_code)

        except Exception as e:
            logger.debug(f"[IDOR] Request failed: {e}")
            return (None, 0, None)

    async def _fetch_full_response(
        self, url: str, param: str, value: str, method: str = "GET"
    ) -> Optional[httpx.Response]:
        """Fetch a full response object for detailed analysis."""
        try:
            headers = get_headers(session_manager=self.session_manager, deterministic=True)
            params = {param: value}

            if method == "GET":
                return await self.client.get(url, params=params, headers=headers)
            elif method == "POST":
                return await self.client.post(url, data=params, headers=headers)
        except Exception:
            return None
