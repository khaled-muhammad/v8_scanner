"""XSS tester module handling payload execution and detection."""

import asyncio
import hashlib
import html
import logging
import httpx
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import unquote

from src.utils.detection_helpers import is_significant_change
from src.utils.url_utils import ensure_url_protocol
from src.utils.context_analyzer import detect_reflection_context, analyze_csp
from .payloads import filter_payloads_for_csp
from src.utils.finding_utils import record_finding
from src.utils.http_utils import get_headers

logger = logging.getLogger(__name__)

# Maximum response size to prevent memory issues
MAX_RESPONSE_SIZE = 1024 * 100  # 100KB


class XSSTester:
    """Class for testing XSS payloads against targets."""

    def __init__(self, client, db, rule_engine, session_manager, db_lock):
        """
        Initialize the XSS tester.

        Args:
            client: HTTPX client for making requests
            db: Database connection for storing results
            rule_engine: Rule engine for evaluating results
            session_manager: Session manager for managing authentication
            db_lock: Lock for thread-safe database access
        """
        self.client = client
        self.db = db
        self.rule_engine = rule_engine
        self.session_manager = session_manager
        self.db_lock = db_lock
        self.findings: List[dict] = []
        # NEW: Deduplication - prevent recording same URL+param multiple times
        self._detected_combinations: set = set()

    def reset_state(self) -> None:
        """Clear cached findings before استخدام الماسح."""
        self.findings.clear()
        self._detected_combinations.clear()  # Also reset deduplication

    def collect_findings(self) -> List[dict]:
        """استرجاع النتائج المكتشفة وإفراغ المخزن الداخلي."""
        collected = list(self.findings)
        self.findings.clear()
        return collected

    async def test_request(
        self,
        url,
        param,
        payload,
        method="GET",
        json_mode=False,
        header_inject=False,
        csrf_tokens=None,
    ):
        """
        Test a single XSS payload against a target URL.

        Args:
            url: Target URL
            param: Parameter name to inject the payload into
            payload: XSS payload to test
            method: HTTP method (GET or POST)
            json_mode: Whether to send the payload as JSON
            header_inject: Whether to inject the payload in headers
            csrf_tokens: CSRF tokens to include in the request

        Returns:
            bool: True if the test found a vulnerability, False otherwise
        """
        try:
            # Use deterministic, merged headers from SessionManager
            headers = get_headers(
                session_manager=self.session_manager, deterministic=True
            )

            # Set up request parameters
            params = {param: payload} if method == "GET" and not json_mode else None
            data = {param: payload} if method == "POST" and not json_mode else None
            json_data = {param: payload} if json_mode else None

            # Add CSRF tokens if provided
            if csrf_tokens and data:
                data.update(csrf_tokens)
            elif csrf_tokens and json_data:
                json_data.update(csrf_tokens)

            # Inject payload in header if requested
            if header_inject:
                headers[param] = payload

            logger.debug(
                f"XSS test: {method} {url} param={param} payload={payload} json={json_mode}"
            )

            # Make the request
            if method == "GET":
                response = await self.client.get(url, params=params, headers=headers)
            elif method == "POST":
                response = await self.client.post(
                    url,
                    params=None if json_mode else params,
                    data=data,
                    json=json_data,
                    headers=headers,
                )
            else:
                return False

            logger.debug(
                f"Got response: status={response.status_code} length={len(response.text)}"
            )

            if response:
                # Analyze the response for XSS indicators
                analysis_result = self.analyze_response(response, payload, param)
                if analysis_result["vulnerable"]:
                    confidence = analysis_result["confidence_score"]
                    
                    # DEDUPLICATION: Only log/record if not already detected for this URL+param
                    dedup_key = f"{url}:{param}"
                    if dedup_key in self._detected_combinations:
                        # Already detected, skip logging to prevent spam
                        return True  # Still return True as it IS vulnerable
                    
                    # Mark as detected
                    self._detected_combinations.add(dedup_key)
                    
                    if confidence >= 60:
                        severity = "High"
                    elif confidence >= 45:
                        severity = "Medium"
                    else:
                        severity = "Low"

                    # FIX: Add proper INFO logging like other scanners
                    logger.info(f"[XSSScanner][XSS] {url} - Confidence: {confidence}% | param={param} | {' | '.join(analysis_result.get('evidence_parts', []))}")
                    logger.warning(f"[XSS] XSS vulnerability detected (confidence: {confidence}%) at {url} param={param}")
                    
                    async with self.db_lock:  # Use async context manager
                        await record_finding(
                            self.findings,
                            self.db,
                            section="xss",
                            url=url,
                            param=param,
                            payload=payload,
                            method=method,
                            json_mode=json_mode,
                            header_inject=header_inject,
                            evidence=analysis_result["evidence"],
                            severity=severity,
                            confidence_score=confidence,
                        )
                    return True

            return False

        except httpx.RequestError as e:
            logger.error(f"XSS request failed: {e}")
            return False
        except Exception as e:
            logger.error(f"Unexpected error in test_request: {e}")
            return False

    def analyze_response(self, response, payload, param):
        """
        Analyze a response for XSS vulnerabilities.

        Args:
            response: HTTPX response object
            payload: The payload that was sent
            param: The parameter name that was injected

        Returns:
            dict: Analysis result with vulnerability indicators
        """
        result = {
            "vulnerable": False,
            "confidence_score": 0,
            "evidence": "",
            "evidence_parts": [],
        }

        # 1) Exact payload reflection (highest confidence)
        # Limit response text size to prevent memory issues
        response_text = response.text[:MAX_RESPONSE_SIZE]
        response_lower = response_text.lower()
        
        # ENHANCED: Check for multiple encoded variations of payload
        payload_reflected = False
        reflection_type = None
        
        # Check exact match first
        if payload in response_text:
            payload_reflected = True
            reflection_type = "EXACT"
        # Check HTML-decoded version (site might have encoded then we decode to compare)
        elif html.unescape(payload) in response_text:
            payload_reflected = True
            reflection_type = "HTML_DECODED"
        # Check if payload appears URL-decoded
        elif unquote(payload) in response_text:
            payload_reflected = True
            reflection_type = "URL_DECODED"
        # Check case-insensitive match
        elif payload.lower() in response_lower:
            payload_reflected = True
            reflection_type = "CASE_INSENSITIVE"
        # NEW: Check for HTML-encoded version in response
        # Site might encode < to &lt; and > to &gt;
        else:
            html_encoded_payload = payload.replace("<", "&lt;").replace(">", "&gt;")
            if html_encoded_payload.lower() in response_lower:
                payload_reflected = True
                reflection_type = "HTML_ENCODED_REFLECTION"
            else:
                # Check for partial key components (script, alert, onerror)
                key_parts = ["<script", "alert(", "onerror=", "onload=", "javascript:", "onfocus=", "onmouseover="]
                for part in key_parts:
                    if part in payload.lower() and part in response_lower:
                        payload_reflected = True
                        reflection_type = f"PARTIAL_{part.upper()}"
                        break
                    # Also check HTML encoded versions
                    encoded_part = part.replace("<", "&lt;")
                    if part in payload.lower() and encoded_part in response_lower:
                        payload_reflected = True
                        reflection_type = f"PARTIAL_ENCODED_{part.upper()}"
                        break
        
        if payload_reflected:
            result["confidence_score"] += 40
            result["evidence_parts"].append("EXACT_PAYLOAD_REFLECTED")

            # Check if payload is in executable context
            payload_index = response_text.find(payload)
            context_before = response_text[max(0, payload_index - 50) : payload_index]
            context_after = response_text[
                payload_index + len(payload) : payload_index + len(payload) + 50
            ]

            # Check for dangerous contexts
            dangerous_prefixes = ["<script", "javascript:", "onerror=", "onload="]
            if any(
                dangerous in context_before.lower() for dangerous in dangerous_prefixes
            ):
                result["confidence_score"] += 30
                result["evidence_parts"].append("EXECUTABLE_CONTEXT")

            # Check if payload breaks out of attributes/tags properly
            if '"' in payload and '"' in context_before:
                result["confidence_score"] += 20
                result["evidence_parts"].append("ATTRIBUTE_BREAKOUT")

            if "<" in payload and ">" in payload:
                result["confidence_score"] += 25
                result["evidence_parts"].append("TAG_INJECTION")

        # 2) FIXED: Only check dangerous elements IF payload was reflected
        # This prevents false positives on normal HTML pages with legitimate scripts
        if payload_reflected:
            dangerous_elements = [
                "<script",
                "javascript:",
                "onerror=",
                "onload=",
                "onclick=",
                "onfocus=",
                "onmouseover=",
            ]
            for element in dangerous_elements:
                # Only count if the dangerous element is NEAR the reflected payload
                if element in response_text.lower():
                    payload_idx = response_text.lower().find(payload.lower())
                    element_idx = response_text.lower().find(element)
                    # Only count if element is within 200 chars of payload
                    if abs(payload_idx - element_idx) < 200:
                        result["confidence_score"] += 10  # Reduced from 15
                        result["evidence_parts"].append(f"NEARBY_DANGEROUS_{element.upper()}")
                        break  # Only count once, not for every element

        # 3) Check for XSS indicators in response headers
        dangerous_headers = ["content-type", "x-xss-protection"]
        for header_name, header_value in response.headers.items():
            if header_name.lower() in dangerous_headers:
                if (
                    "text/html" in header_value.lower()
                    and "charset" not in header_value.lower()
                ):
                    result["confidence_score"] += 5  # Reduced from 10
                    result["evidence_parts"].append("MISSING_CHARSET")
                if "x-xss-protection" in header_name.lower() and "0" in header_value:
                    result["confidence_score"] += 10  # Reduced from 15
                    result["evidence_parts"].append("XSS_PROTECTION_DISABLED")

        # 4) Check for CSP bypass indicators
        csp_header = response.headers.get("Content-Security-Policy", "")
        if not csp_header:
            result["confidence_score"] += 5  # Reduced from 10
            result["evidence_parts"].append("NO_CSP")
        elif "unsafe-inline" in csp_header:
            result["confidence_score"] += 10  # Reduced from 15
            result["evidence_parts"].append("UNSAFE_INLINE_CSP")

        # 5) DOM-based XSS indicators - ONLY if payload reflected
        if payload_reflected:
            dom_indicators = ["document.write", "innerhtml", "eval(", "settimeout("]
            if any(
                dom_indicator in response_text.lower() for dom_indicator in dom_indicators
            ):
                result["confidence_score"] += 15
                result["evidence_parts"].append("DOM_MANIPULATION")
        
        # FIX: Only add confidence if payload was reflected AND patterns match
        # REMOVED: aggressive detection that caused false positives
        if not payload_reflected:
            result["evidence_parts"].append("PAYLOAD_NOT_REFLECTED")
            # CRITICAL FIX: Do NOT add any confidence for non-reflected payloads
            # XSS requires payload execution/reflection - not just sending payloads
            # Stored XSS detection should use separate heuristics with baseline comparison
        
        # FIX: Security header bonus ONLY if payload was reflected
        # Sites without headers are NOT vulnerable just because they lack headers
        if payload_reflected:
            no_xss_protection = "x-xss-protection" not in [h.lower() for h in response.headers.keys()]
            no_csp = "content-security-policy" not in [h.lower() for h in response.headers.keys()]
            if no_xss_protection and no_csp:
                result["confidence_score"] += 10  # Reduced and only if reflected
                result["evidence_parts"].append("NO_SECURITY_HEADERS")

        # Determine if vulnerable based on confidence score
        # FIX: Raised threshold from 15 to 40 AND require reflection
        # Threshold 40 = reflected payload (40) + some context indicator
        if result["confidence_score"] >= 40 and payload_reflected:
            result["vulnerable"] = True

            # Determine severity based on confidence score
            severity = (
                "High"
                if result["confidence_score"] >= 60
                else "Medium" if result["confidence_score"] >= 45 else "Low"
            )

            # Generate evidence string
            # Limit response text to prevent memory issues
            # This line is already present at the beginning of the function,
            # so we use the already limited response_text.
            
            context_extract = ""
            if payload in response_text:
                payload_idx = response_text.find(payload)
                context_extract = response_text[
                    max(0, payload_idx - 30) : payload_idx + len(payload) + 30
                ]

            result["evidence"] = (
                f"Confidence: {result['confidence_score']}% | "
                + " | ".join(result["evidence_parts"])
                + f" | Payload: {payload} | Context: {context_extract if payload in response.text else 'Not found'}"
            )

        return result
