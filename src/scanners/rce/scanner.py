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
            
            # Test Linux and Windows payloads
            for os_type in ["linux", "windows"]:
                payloads = PayloadGenerator.generate_rce_payloads(os_type)
                
                for payload in payloads:
                    vuln = await self._test_time_based_rce(
                        target, query_params, param, payload, baseline['latency']
                    )
                    if vuln:
                        vulnerabilities.append(vuln)
                        # High confidence finding, stop injecting on this param to be safe
                        break 
        
        return vulnerabilities

    async def _measure_baseline(self, url: str) -> Dict:
        """Measure baseline latency."""
        try:
            start = time.time()
            await self.client.get(url, timeout=10)
            return {"latency": time.time() - start}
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
                    type="RCE (Blind Time-Based)",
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
