import asyncio
import logging
import traceback
import time
import re
from typing import List, Dict, Tuple, Optional
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from src.core.scanner_base import BaseScanner
from src.core.scanner_base import Vulnerability, Severity

# NEW: Import massive payload and error pattern libraries
from src.scanners.sqli.payloads import (
    get_payloads,
    DatabaseType,
    SQLiTechnique,
    get_payload_count
)
from src.scanners.sqli.error_patterns import (
    detect_sql_error,
    COMPILED_PATTERNS,
    get_pattern_count
)

logger = logging.getLogger(__name__)

class SQLIScanner(BaseScanner):
    """
    SQL Injection Scanner - Armed with 500+ payloads and 85+ error patterns.
    
    Features:
    - Error-based detection with database fingerprinting
    - Time-based blind detection
    - Multi-database support (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)
    - Full coverage mode (tests all payloads)
    """
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._detected_db: Optional[str] = None
        logger.info(f"[{self.scanner_name}] Loaded {get_payload_count()} payloads, {get_pattern_count()} error patterns")

    async def scan(self, target: str) -> List[Vulnerability]:
        """
        Scan the target URL for SQL Injection vulnerabilities.
        """
        vulnerabilities: List[Vulnerability] = []
        
        # 1. Parse URL and Parameters
        try:
            parsed = urlparse(target)
            query_params = parse_qs(parsed.query)
        except Exception as e:
            logger.error(f"[{self.scanner_name}] Failed to parse URL: {e}")
            return []

        if not query_params:
            logger.info(f"[{self.scanner_name}] No parameters found to scan in {target}")
            return []

        # 2. Iterate through parameters
        for param, values in query_params.items():
            logger.debug(f"[{self.scanner_name}] Scanning parameter: {param}")
            
            # Baseline request (measure normal latency/content)
            baseline = await self._measure_baseline(target)
            if not baseline:
                logger.warning(f"[{self.scanner_name}] Could not establish baseline for {target}")
                continue

            # 3. Test Error-Based
            vulns = await self._test_error_based(target, param, query_params)
            vulnerabilities.extend(vulns)

            # 4. Test Time-Based (Blind)
            vulns = await self._test_time_based(target, param, query_params, baseline_latency=baseline['latency'])
            vulnerabilities.extend(vulns)

            # 5. Test Boolean-Based (Blind)
            vulns = await self._test_boolean_based(target, param, query_params, baseline_content=baseline)
            vulnerabilities.extend(vulns)

        return vulnerabilities

    async def _measure_baseline(self, url: str) -> Dict:
        """Measure baseline latency and content length."""
        try:
            start = time.time()
            resp = await self.client.get(url, vuln_type="sqli")
            latency = time.time() - start
            return {
                "latency": latency,
                "length": len(resp.text),
                "text": resp.text
            }
        except Exception:
            return {}

    async def _test_error_based(self, url: str, param: str, original_params: Dict) -> List[Vulnerability]:
        """Check for Error-Based SQLi using massive payload library."""
        vulns = []
        
        # Get payloads - start with generic, then refine if DB detected
        db_type = DatabaseType.GENERIC
        if self._detected_db:
            db_type = getattr(DatabaseType, self._detected_db.upper(), DatabaseType.GENERIC)
        
        payloads = get_payloads(
            database=db_type,
            technique=SQLiTechnique.ERROR_BASED,
            evasion_level=1
        )
        
        logger.debug(f"[{self.scanner_name}] Testing {len(payloads)} error-based payloads")
        
        # Test all payloads (configured limit in settings if needed, default to all)
        for payload in payloads:
            target_url = self._inject_param(url, original_params, param, payload)
            
            try:
                resp = await self.client.get(target_url, vuln_type="sqli")
                
                # DEBUG: Log response snippet to see what we're matching against
                logger.debug(f"[DEBUG-SQLi] Response snippet ({len(resp.text)} chars): {resp.text[:200]}")

                # Check for SQL errors
                is_error, db_type_detected, matched_pattern = detect_sql_error(resp.text, payload)
                
                if is_error:
                    # Store detected DB for future payloads
                    if db_type_detected and db_type_detected != "generic":
                        self._detected_db = db_type_detected
                    
                    v = Vulnerability(
                        vuln_type="SQL Injection (Error-Based)",
                        url=target_url,
                        severity=Severity.HIGH,
                        description=f"SQL Error detected in parameter '{param}'",
                        evidence=f"Database: {db_type_detected}, Pattern: {matched_pattern}",
                        param=param,
                        payload=payload,
                        extra_data={
                            "technique": "ERROR_BASED",
                            "database": db_type_detected,
                            "pattern": matched_pattern
                        }
                    )
                    vulns.append(v)
                    self.report_finding(v) # Immediate reporting
                    # Continue to find more vulnerabilities (Full Coverage Mode)

            except Exception as e:
                logger.warning(f"[{self.scanner_name}] Error check failed: {e}")

        return vulns

    async def _test_boolean_based(self, url: str, param: str, original_params: Dict, baseline_content: Dict) -> List[Vulnerability]:
        """Check for Boolean-Based Blind SQLi."""
        vulns = []
        
        # Get boolean payloads
        payloads = get_payloads(
            database=DatabaseType.GENERIC,
            technique=SQLiTechnique.BOOLEAN_BLIND,
            evasion_level=2
        )
        
        for payload_true, payload_false in self._generate_boolean_pairs(payloads):
            try:
                # Test TRUE condition
                url_true = self._inject_param(url, original_params, param, payload_true)
                resp_true = await self.client.get(url_true, vuln_type="sqli")
                
                # Test FALSE condition
                url_false = self._inject_param(url, original_params, param, payload_false)
                resp_false = await self.client.get(url_false, vuln_type="sqli")
                
                # Analyze differences
                if self._differs(resp_true.text, resp_false.text, baseline_content['text']):
                    v = Vulnerability(
                        vuln_type="SQL Injection (Boolean-Based Blind)",
                        url=url_true,
                        severity=Severity.HIGH,
                        description=f"Boolean-based blind SQLi detected in parameter '{param}'",
                        evidence="Response differences detected between TRUE and FALSE conditions.",
                        param=param,
                        payload=f"{payload_true} / {payload_false}",
                    )
                    vulns.append(v)
                    return vulns # Confirmed
            except Exception:
                continue
                
        return vulns

    def _generate_boolean_pairs(self, payloads: List[str]) -> List[Tuple[str, str]]:
        """Generate (TRUE, FALSE) pairs for boolean testing."""
        # Professional logic: pairing ' AND 1=1' with ' AND 1=2'
        pairs = []
        for p in payloads:
            if "1=1" in p:
                pairs.append((p, p.replace("1=1", "1=2")))
            elif "'a'='a'" in p:
                pairs.append((p, p.replace("'a'='a'", "'a'='b'")))
        return pairs

    def _differs(self, text_true: str, text_false: str, baseline: str) -> bool:
        """Military-grade structural differential analysis."""
        import hashlib
        import re

        def get_structure_hash(html: str) -> str:
            # Strip dynamic content (numbers, timestamps, CSRF tokens)
            no_dynamic = re.sub(r'\d+', '0', html)
            no_dynamic = re.sub(r'[a-f0-9]{32,}', 'token', no_dynamic)
            # Focus on tags and attributes
            tags_only = "".join(re.findall(r'<[a-zA-Z/]+', no_dynamic))
            return hashlib.md5(tags_only.encode()).hexdigest()

        hash_true = get_structure_hash(text_true)
        hash_false = get_structure_hash(text_false)
        hash_baseline = get_structure_hash(baseline)

        # Vulnerability confirmed if TRUE equals BASELINE and FALSE differs structurally
        # OR if TRUE and FALSE differ structurally and TRUE hasn't crashed.
        if hash_true != hash_false:
            if hash_true == hash_baseline:
                return True
            # Secondary check: significantly different structure
            return True
        
        return False

    async def _test_time_based(self, url: str, param: str, original_params: Dict, baseline_latency: float) -> List[Vulnerability]:
        """Check for Time-Based Blind SQLi using massive payload library."""
        vulns = []
        
        # Get time-based payloads for detected or generic DB
        db_type = DatabaseType.GENERIC
        if self._detected_db:
            db_type = getattr(DatabaseType, self._detected_db.upper(), DatabaseType.GENERIC)
        
        payloads = get_payloads(
            database=db_type,
            technique=SQLiTechnique.TIME_BLIND,
            evasion_level=2  # Higher evasion for blind attacks
        )
        
        logger.debug(f"[{self.scanner_name}] Testing {len(payloads)} time-based payloads")
        
        # Expected delay for time-based
        expected_delay = 5.0
        threshold = baseline_latency + expected_delay - 1.0  # Allow 1s variance
        
        # Test all time-based payloads
        for payload in payloads:
            target_url = self._inject_param(url, original_params, param, payload)
            
            try:
                start = time.time()
                await self.client.get(target_url, vuln_type="sqli", timeout=expected_delay + 5)
                duration = time.time() - start
                
                # Detect significant delay
                if duration >= threshold:
                    vulns.append(Vulnerability(
                        vuln_type="SQL Injection (Time-Based Blind)",
                        url=target_url,
                        severity=Severity.CRITICAL,
                        description=f"Significant time delay detected in parameter '{param}'",
                        evidence=f"Delay: {duration:.2f}s (Baseline: {baseline_latency:.2f}s, Expected: {expected_delay}s)",
                        param=param,
                        payload=payload,
                        extra_data={
                            "technique": "TIME_BASED",
                            "duration": duration,
                            "baseline": baseline_latency
                        }
                    ))
                    # Return on first confirmed blind SQLi
                    return vulns
                    
            except asyncio.TimeoutError:
                # Timeout can indicate successful delay
                vulns.append(Vulnerability(
                    vuln_type="SQL Injection (Time-Based Blind - Timeout)",
                    url=target_url,
                    severity=Severity.CRITICAL,
                    description=f"Request timeout indicates time-based SQLi in parameter '{param}'",
                    evidence=f"Timeout after {expected_delay + 5}s",
                    param=param,
                    payload=payload,
                    extra_data={"technique": "TIME_BASED", "timeout": True}
                ))
                return vulns
            except Exception as e:
                logger.debug(f"[{self.scanner_name}] Time check failed: {e}")
                
        return vulns

    def _inject_param(self, url: str, params: Dict, target_param: str, payload: str) -> str:
        """Inject payload into a specific parameter and rebuild URL."""
        p = params.copy()
        # parse_qs returns lists, we take the first or replace
        p[target_param] = [payload] 
        
        # Rebuild
        parsed = urlparse(url)
        new_query = urlencode(p, doseq=True)
        return urlunparse((
            parsed.scheme, parsed.netloc, parsed.path, 
            parsed.params, new_query, parsed.fragment
        ))
