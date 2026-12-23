import logging
import time
import asyncio
from typing import List, Dict, Any
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from src.core.scanner_base import BaseScanner
from src.core.scanner_base import Vulnerability, Severity
from src.core.payloads.generator import PayloadGenerator

logger = logging.getLogger(__name__)

from src.utils.http_utils import resilient_request, get_headers

class RCEScanner(BaseScanner):
    """
     RCE Scanner.
    Detects OS Command Injection using safe time-based blind injection.
    """

    def __init__(self, config=None, client=None):
        super().__init__(config, client)

    # Output-based detection patterns (OS command output fingerprints)
    OUTPUT_PATTERNS = [
        # /etc/passwd
        (r'root:.*:0:0:', "OS_PASSWD_FILE", "linux"),
        # id / whoami output
        (r'uid=\d+\(\w+\)\s+gid=\d+', "OS_ID_OUTPUT", "linux"),
        # Windows systeminfo
        (r'Windows\s+\w+\s+\[Version\s+[\d.]+\]', "WINDOWS_VERSION", "windows"),
        # uname -a
        (r'Linux\s+\S+\s+\d+\.\d+\.\d+', "UNAME_OUTPUT", "linux"),
        # ifconfig / ip addr
        (r'inet\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', "NETWORK_CONFIG", "linux"),
        # ping output
        (r'(\d+)\s+bytes\s+from\s+\d{1,3}\.\d{1,3}', "PING_OUTPUT", "any"),
        # ls / dir output after injection
        (r'(?:total\s+\d+|Directory\s+of\s+)', "DIRECTORY_LISTING", "any"),
    ]

    # Output-based RCE payloads (produce visible output)
    OUTPUT_PAYLOADS = [
        # Command separator + id
        (";id", "linux"), ("|id", "linux"), ("&&id", "linux"),
        ("`id`", "linux"), ("$(id)", "linux"),
        # Command separator + cat /etc/passwd
        (";cat /etc/passwd", "linux"), ("|cat /etc/passwd", "linux"),
        ("&&cat /etc/passwd", "linux"),
        # Windows
        ("|whoami", "windows"), ("&whoami", "windows"),
        # Backtick + subshell
        (";echo v8_rce_$(whoami)_confirmed", "linux"),
        ("|echo v8_rce_%username%_confirmed", "windows"),
    ]

    async def scan(self, target: str) -> List[Vulnerability]:
        vulnerabilities: List[Vulnerability] = []
        
        try:
            parsed = urlparse(target)
            query_params = parse_qs(parsed.query)
        except Exception:
            return []

        if not query_params:
            return []

        # Baseline measurement
        baseline = await self._measure_baseline(target)
        if not baseline:
            return []

        for param, values in query_params.items():
            logger.debug(f"[{self.scanner_name}] Scanning param: {param}")
            found = False
            
            # ── Phase 1: Output-based detection (fastest, most reliable) ──
            for payload, os_type in self.OUTPUT_PAYLOADS:
                vuln = await self._test_output_rce(target, query_params, param, payload, baseline.get('text', ''))
                if vuln:
                    vulnerabilities.append(vuln)
                    found = True
                    break
            
            if found:
                continue
            
            # ── Phase 2: Time-based blind detection ──
            for os_type in ["linux", "windows"]:
                payloads = PayloadGenerator.generate_rce_payloads(os_type)
                for payload in payloads:
                    vuln = await self._test_time_based_rce(
                        target, query_params, param, payload, baseline['latency']
                    )
                    if vuln:
                        vulnerabilities.append(vuln)
                        found = True
                        break
                if found:
                    break
        
        return vulnerabilities

    async def _test_output_rce(self, url: str, params: Dict, param: str, payload: str, baseline_body: str) -> Any:
        """Test for RCE by checking if command output appears in response."""
        import re as _re
        target_url = self._inject_param(url, params, param, payload)
        
        try:
            resp = await self.client.get(target_url, timeout=10, vuln_type="rce")
            if not resp or not resp.text:
                return None
            
            body = resp.text
            
            # Check for V8 marker — reject plain reflection of unevaluated payload
            if (
                "v8_rce_" in body
                and "_confirmed" in body
                and payload not in body
                and "$(whoami)" not in body
                and "%username%" not in body
                and "v8_rce_" not in (baseline_body or "")
            ):
                return Vulnerability(
                    vuln_type="RCE (Command Injection)",
                    url=target_url,
                    severity=Severity.CRITICAL,
                    description=f"OS Command Injection confirmed in parameter '{param}'",
                    evidence=f"Command output detected in response: v8_rce marker found",
                    param=param,
                    payload=payload,
                    extra_data={"technique": "OUTPUT_BASED", "marker": "v8_rce_confirmed"}
                )
            
            # Check for known OS output patterns NOT in baseline
            for pattern, label, os_type in self.OUTPUT_PATTERNS:
                matches_in_response = _re.findall(pattern, body, _re.I)
                matches_in_baseline = _re.findall(pattern, baseline_body, _re.I) if baseline_body else []
                
                if matches_in_response and not matches_in_baseline:
                    return Vulnerability(
                        vuln_type="RCE (Command Injection)",
                        url=target_url,
                        severity=Severity.CRITICAL,
                        description=f"OS Command Injection in parameter '{param}' — {label}",
                        evidence=f"Command output detected: {matches_in_response[0][:100]}",
                        param=param,
                        payload=payload,
                        extra_data={"technique": "OUTPUT_BASED", "pattern": label, "os_type": os_type}
                    )
        except Exception as e:
            logger.debug(f"[{self.scanner_name}] Output RCE test failed: {e}")
        
        return None

    async def _measure_baseline(self, url: str) -> Dict:
        """Measure baseline latency and capture response text."""
        try:
            start = time.time()
            resp = await self.client.get(url, timeout=10)
            return {
                "latency": time.time() - start,
                "text": resp.text if resp else "",
            }
        except Exception:
            return {}

    async def _test_time_based_rce(self, url: str, params: Dict, param: str, payload: str, baseline: float) -> Any:
        # Determine expected delay based on payload content (heuristic)
        # e.g. "sleep 5" -> 5s
        expected_delay = 5.0
        if "ping" in payload: 
             # ping -n 6 usually takes ~5-6s
             expected_delay = 5.0
             
        target_url = self._inject_param(url, params, param, payload)
        
        try:
            start = time.time()
            await self.client.get(target_url, timeout=expected_delay + 5)
            duration = time.time() - start
            
            # Threshold: Duration must be significantly higher than baseline + delay
            if duration >= expected_delay - 1.0 and duration > baseline + 2.0:
                 return Vulnerability(
                    vuln_type="RCE (Blind Time-Based)",
                    url=target_url,
                    severity=Severity.CRITICAL,
                    description=f"OS Command Injection detected in parameter '{param}'",
                    evidence=f"Time delay: {duration:.2f}s (Expected: {expected_delay}s)",
                    param=param,
                    payload=payload,
                    extra_data={"os_type": "windows" if "ping" in payload else "linux"}
                )
        except Exception:
            # Timeout is strictly speaking a signal too, but we treat it carefully
            pass  # Logged above or intentional skip
            
        return None

    def _inject_param(self, url: str, params: Dict, target_param: str, payload: str) -> str:
        p = params.copy()
        p[target_param] = [payload]
        parsed = urlparse(url)
        new_query = urlencode(p, doseq=True)
        return urlunparse((
            parsed.scheme, parsed.netloc, parsed.path, 
            parsed.params, new_query, parsed.fragment
        ))
