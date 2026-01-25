"""
HTTP Request Smuggling Scanner.

Detects desynchronization vulnerabilities using timing-based detection.

Detection Strategy:
1. Send baseline request, measure timing
2. Send smuggling probe
3. Send follow-up request
4. Compare follow-up timing/behavior with baseline
5. Significant deviation = potential vulnerability

Author: V-8 Security Research Team
"""

import asyncio
import logging
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from src.core.scanner_base import BaseScanner, Vulnerability, Severity
from .payloads import (
    SmugglingPayload,
    SmugglingTechnique,
    SMUGGLING_PAYLOADS,
    CL_TE_PAYLOADS,
    TE_CL_PAYLOADS,
    TE_TE_PAYLOADS,
)

logger = logging.getLogger(__name__)


@dataclass
class Baseline:
    """Baseline measurements for comparison."""
    response_time: float
    status_code: int
    content_length: int
    response_hash: str
    timestamp: float = field(default_factory=time.time)


@dataclass
class DetectionResult:
    """Result of a smuggling detection attempt."""
    is_vulnerable: bool
    technique: SmugglingTechnique
    payload_name: str
    confidence: float  # 0.0 - 1.0
    evidence: str
    timing_diff: float = 0.0
    status_diff: bool = False


class SmugglingScanner(BaseScanner):
    """
    HTTP Request Smuggling Scanner.
    
    Detects CL.TE, TE.CL, TE.TE, and H2 smuggling vulnerabilities
    using timing-based differential analysis.
    """
    
    # Detection thresholds
    TIMING_THRESHOLD = 5.0  # Seconds difference to flag as suspicious
    TIMEOUT = 10.0          # Request timeout
    MAX_RETRIES = 2         # Retries for confirmation
    
    def __init__(self, client=None, **kwargs):
        """Initialize the smuggling scanner."""
        super().__init__(client, **kwargs)
        self.scanner_name = "SmugglingScanner"
    
    async def scan(self, target: str) -> List[Vulnerability]:
        """
        Scan target for HTTP request smuggling vulnerabilities.
        
        Args:
            target: URL to scan
            
        Returns:
            List of discovered vulnerabilities
        """
        vulnerabilities: List[Vulnerability] = []
        
        # Parse target
        parsed = urlparse(target)
        host = parsed.netloc
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        use_ssl = parsed.scheme == 'https'
        path = parsed.path or '/'
        
        logger.info(f"[{self.scanner_name}] Starting smuggling scan on {host}:{port}")
        
        # 1. Get baseline
        baseline = await self._get_baseline(target)
        if not baseline:
            logger.warning(f"[{self.scanner_name}] Could not establish baseline for {target}")
            return []
        
        logger.debug(f"[{self.scanner_name}] Baseline: {baseline.response_time:.2f}s, status={baseline.status_code}")
        
        # 2. Test each technique
        techniques = [
            (SmugglingTechnique.CL_TE, CL_TE_PAYLOADS, self._test_cl_te),
            (SmugglingTechnique.TE_CL, TE_CL_PAYLOADS, self._test_te_cl),
            (SmugglingTechnique.TE_TE, TE_TE_PAYLOADS, self._test_te_te),
        ]
        
        for technique, payloads, tester in techniques:
            logger.debug(f"[{self.scanner_name}] Testing {technique.value}")
            
            for payload in payloads:
                try:
                    result = await tester(host, port, use_ssl, path, payload, baseline)
                    
                    if result.is_vulnerable and result.confidence >= 0.7:
                        # Confirm with retry
                        confirmed = await self._confirm_vulnerability(
                            host, port, use_ssl, path, payload, baseline, tester
                        )
                        
                        if confirmed:
                            vuln = Vulnerability(
                                type=f"HTTP Request Smuggling ({technique.value.upper()})",
                                url=target,
                                severity=Severity.CRITICAL,
                                description=f"Request smuggling detected using {payload.name}: {payload.description}",
                                evidence=result.evidence,
                                param="",
                                payload=payload.name,
                                extra_data={
                                    "technique": technique.value,
                                    "confidence": result.confidence,
                                    "timing_diff": result.timing_diff,
                                    "expected_behavior": payload.expected_behavior,
                                }
                            )
                            vulnerabilities.append(vuln)
                            logger.warning(f"[{self.scanner_name}] CONFIRMED: {technique.value} vulnerability!")
                            
                except Exception as e:
                    logger.debug(f"[{self.scanner_name}] Error testing {payload.name}: {e}")
        
        return vulnerabilities
    
    async def _get_baseline(self, target: str) -> Optional[Baseline]:
        """Get baseline measurements for the target."""
        try:
            start = time.time()
            resp = await self.client.get(target, timeout=self.TIMEOUT)
            elapsed = time.time() - start
            
            import hashlib
            body_hash = hashlib.md5(resp.text.encode()).hexdigest()[:16]
            
            return Baseline(
                response_time=elapsed,
                status_code=resp.status_code,
                content_length=len(resp.text),
                response_hash=body_hash,
            )
        except Exception as e:
            logger.debug(f"[{self.scanner_name}] Baseline failed: {e}")
            return None
    
    async def _send_raw_request(
        self,
        host: str,
        port: int,
        use_ssl: bool,
        raw_request: bytes,
        timeout: float = 10.0
    ) -> Tuple[bytes, float]:
        """
        Send raw HTTP request via socket.
        
        Returns:
            Tuple of (response_bytes, elapsed_time)
        """
        start = time.time()
        response = b""
        
        try:
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            
            if use_ssl:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=host)
            
            # Connect and send
            sock.connect((host, port))
            sock.sendall(raw_request)
            
            # Receive response
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                except socket.timeout:
                    break
            
            sock.close()
            
        except Exception as e:
            logger.debug(f"[{self.scanner_name}] Raw request error: {e}")
        
        elapsed = time.time() - start
        return response, elapsed
    
    async def _test_cl_te(
        self,
        host: str,
        port: int,
        use_ssl: bool,
        path: str,
        payload: SmugglingPayload,
        baseline: Baseline
    ) -> DetectionResult:
        """Test for CL.TE smuggling."""
        # Prepare payload
        raw_request = payload.raw_request.replace(b"TARGET", host.encode())
        raw_request = raw_request.replace(b"POST /", f"POST {path}".encode())
        
        # Send smuggling probe
        _, probe_time = await self._send_raw_request(host, port, use_ssl, raw_request)
        
        # Wait briefly
        await asyncio.sleep(0.1)
        
        # Send follow-up request
        follow_up = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        
        follow_response, follow_time = await self._send_raw_request(host, port, use_ssl, follow_up)
        
        # Analyze results
        timing_diff = follow_time - baseline.response_time
        
        # Check for indicators
        is_timeout = follow_time > self.TIMING_THRESHOLD
        is_error = b"400 Bad Request" in follow_response or b"GPOST" in follow_response
        
        is_vulnerable = is_timeout or is_error
        confidence = 0.0
        
        if is_timeout:
            confidence = min(timing_diff / 10.0, 1.0)  # Max at 10 seconds
        if is_error:
            confidence = max(confidence, 0.9)
        
        evidence = f"Timing diff: {timing_diff:.2f}s"
        if is_error:
            evidence += f", Error response detected"
        
        return DetectionResult(
            is_vulnerable=is_vulnerable,
            technique=SmugglingTechnique.CL_TE,
            payload_name=payload.name,
            confidence=confidence,
            evidence=evidence,
            timing_diff=timing_diff,
            status_diff=is_error,
        )
    
    async def _test_te_cl(
        self,
        host: str,
        port: int,
        use_ssl: bool,
        path: str,
        payload: SmugglingPayload,
        baseline: Baseline
    ) -> DetectionResult:
        """Test for TE.CL smuggling."""
        # Similar to CL.TE but looking for different indicators
        raw_request = payload.raw_request.replace(b"TARGET", host.encode())
        raw_request = raw_request.replace(b"POST /", f"POST {path}".encode())
        
        # Send smuggling probe
        _, probe_time = await self._send_raw_request(host, port, use_ssl, raw_request)
        
        await asyncio.sleep(0.1)
        
        # Send follow-up
        follow_up = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        
        follow_response, follow_time = await self._send_raw_request(host, port, use_ssl, follow_up)
        
        timing_diff = follow_time - baseline.response_time
        
        # TE.CL typically causes the backend to wait for more data
        is_timeout = follow_time > self.TIMING_THRESHOLD
        is_error = b"400" in follow_response or b"405" in follow_response
        
        is_vulnerable = is_timeout or is_error
        confidence = 0.0
        
        if is_timeout:
            confidence = min(timing_diff / 10.0, 1.0)
        if is_error:
            confidence = max(confidence, 0.8)
        
        return DetectionResult(
            is_vulnerable=is_vulnerable,
            technique=SmugglingTechnique.TE_CL,
            payload_name=payload.name,
            confidence=confidence,
            evidence=f"Timing diff: {timing_diff:.2f}s, Error: {is_error}",
            timing_diff=timing_diff,
            status_diff=is_error,
        )
    
    async def _test_te_te(
        self,
        host: str,
        port: int,
        use_ssl: bool,
        path: str,
        payload: SmugglingPayload,
        baseline: Baseline
    ) -> DetectionResult:
        """Test for TE.TE obfuscation smuggling."""
        raw_request = payload.raw_request.replace(b"TARGET", host.encode())
        raw_request = raw_request.replace(b"POST /", f"POST {path}".encode())
        
        _, probe_time = await self._send_raw_request(host, port, use_ssl, raw_request)
        
        await asyncio.sleep(0.1)
        
        follow_up = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        
        follow_response, follow_time = await self._send_raw_request(host, port, use_ssl, follow_up)
        
        timing_diff = follow_time - baseline.response_time
        is_timeout = follow_time > self.TIMING_THRESHOLD
        is_error = b"400" in follow_response
        
        is_vulnerable = is_timeout or is_error
        confidence = 0.0
        
        if is_timeout:
            confidence = min(timing_diff / 10.0, 1.0)
        if is_error:
            confidence = max(confidence, 0.75)
        
        return DetectionResult(
            is_vulnerable=is_vulnerable,
            technique=SmugglingTechnique.TE_TE,
            payload_name=payload.name,
            confidence=confidence,
            evidence=f"Timing diff: {timing_diff:.2f}s",
            timing_diff=timing_diff,
            status_diff=is_error,
        )
    
    async def _confirm_vulnerability(
        self,
        host: str,
        port: int,
        use_ssl: bool,
        path: str,
        payload: SmugglingPayload,
        baseline: Baseline,
        tester
    ) -> bool:
        """Confirm a vulnerability with additional tests."""
        confirmed_count = 0
        
        for _ in range(self.MAX_RETRIES):
            await asyncio.sleep(1.0)  # Cool-down between tests
            
            result = await tester(host, port, use_ssl, path, payload, baseline)
            if result.is_vulnerable and result.confidence >= 0.6:
                confirmed_count += 1
        
        # Require majority confirmation
        return confirmed_count >= (self.MAX_RETRIES // 2 + 1)


__all__ = ['SmugglingScanner', 'Baseline', 'DetectionResult']
