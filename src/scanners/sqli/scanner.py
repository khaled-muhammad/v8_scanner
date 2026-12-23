import asyncio
import logging
import traceback
import time
import re
from typing import List, Dict, Tuple, Optional, Any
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
    client: Any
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

    async def scan(self, target: str, **kwargs) -> List[Vulnerability]:
        """
        Scan the target URL for SQL Injection vulnerabilities.
        Tests both GET query parameters AND POST form parameters.
        """
        assert self.client is not None, "Scanner client must be initialized before scanning"
        vulnerabilities: List[Vulnerability] = []
        
        # 1. Parse URL and Parameters
        try:
            parsed = urlparse(target)
            query_params = parse_qs(parsed.query)
        except Exception as e:
            logger.error(f"[{self.scanner_name}] Failed to parse URL: {e}")
            return []

        # 2. Test GET query parameters
        if query_params:
            for param, values in query_params.items():
                logger.debug(f"[{self.scanner_name}] Scanning GET param: {param}")
                
                baseline = await self._measure_baseline(target)
                if not baseline:
                    continue

                vulns = await self._test_error_based(target, param, query_params)
                vulnerabilities.extend(vulns)

                vulns = await self._test_time_based(target, param, query_params, baseline_latency=baseline['latency'])
                vulnerabilities.extend(vulns)

                vulns = await self._test_boolean_based(target, param, query_params, baseline_content=baseline)
                vulnerabilities.extend(vulns)

        # 3. Test POST forms on this page
        form_vulns = await self._test_post_forms(target)
        vulnerabilities.extend(form_vulns)

        return vulnerabilities
    
    async def _test_post_forms(self, url: str) -> List[Vulnerability]:
        """Discover and test POST forms for SQL injection."""
        vulns = []
        
        try:
            # Strip query params for form discovery
            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            
            resp = await self.client.get(base_url, vuln_type="sqli")
            if not resp or not resp.text:
                return vulns
            
            # Extract POST forms
            import re as _re
            form_pattern = _re.compile(r'<form\b[^>]*>(.*?)</form>', _re.I | _re.S)
            
            for fm in form_pattern.finditer(resp.text):
                form_tag = fm.group(0)
                form_body = fm.group(1)
                
                # Check method
                mm = _re.search(r'method=["\']([^"\']*)["\']', form_tag, _re.I)
                method = mm.group(1).upper() if mm else "GET"
                if method != "POST":
                    continue
                
                # Extract action
                am = _re.search(r'action=["\']([^"\']*)["\']', form_tag, _re.I)
                action = am.group(1) if am else ""
                from urllib.parse import urljoin
                action_url = urljoin(base_url, action) if action else base_url
                
                # Extract input names
                inputs = {}
                for inp in _re.finditer(r'<input\b[^>]*>', form_body, _re.I):
                    ih = inp.group(0)
                    nm = _re.search(r'name=["\']([^"\']+)["\']', ih, _re.I)
                    if not nm:
                        continue
                    name = nm.group(1)
                    vm = _re.search(r'value=["\']([^"\']*)["\']', ih, _re.I)
                    value = vm.group(1) if vm else "test"
                    tm = _re.search(r'type=["\']([^"\']+)["\']', ih, _re.I)
                    itype = tm.group(1).lower() if tm else "text"
                    if itype in ("submit", "button", "image", "reset"):
                        continue
                    inputs[name] = value
                
                if not inputs:
                    continue
                
                logger.info(f"[{self.scanner_name}] Testing POST form: {action_url} params={list(inputs.keys())}")
                
                # Test each input field for SQLi
                for param_name in inputs:
                    v = await self._test_form_field_sqli(action_url, inputs, param_name)
                    vulns.extend(v)
        
        except Exception as e:
            logger.debug(f"[{self.scanner_name}] POST form discovery failed: {e}")
        
        return vulns
    
    async def _test_form_field_sqli(self, action_url: str, inputs: Dict, target_param: str) -> List[Vulnerability]:
        """Test a single POST form field for SQL injection."""
        vulns = []
        
        # Error-based payloads
        db_type = DatabaseType.GENERIC
        if self._detected_db:
            db_type = getattr(DatabaseType, self._detected_db.upper(), DatabaseType.GENERIC)
        
        payloads = get_payloads(
            database=db_type,
            technique=SQLiTechnique.ERROR_BASED,
            evasion_level=1
        )
        
        for payload in payloads[:30]:  # Limit to top 30 for POST forms
            try:
                data = dict(inputs)
                data[target_param] = payload
                
                resp = await self.client.post(action_url, data=data, vuln_type="sqli")
                if not resp or not resp.text:
                    continue
                
                is_error, db_type_detected, matched_pattern = detect_sql_error(resp.text, payload)
                
                if is_error:
                    if db_type_detected and db_type_detected != "generic":
                        self._detected_db = db_type_detected
                    
                    v = Vulnerability(
                        vuln_type="SQL Injection (Error-Based)",
                        url=action_url,
                        severity=Severity.CRITICAL,
                        description=f"SQL Error detected in POST parameter '{target_param}'",
                        evidence=f"Database: {db_type_detected}, Pattern: {matched_pattern}",
                        param=target_param,
                        payload=payload,
                        extra_data={
                            "technique": "ERROR_BASED",
                            "method": "POST",
                            "database": db_type_detected,
                            "pattern": matched_pattern
                        }
                    )
                    vulns.append(v)
                    self.report_finding(v)
                    return vulns  # One confirmed is enough per param
            
            except Exception as e:
                logger.debug(f"[{self.scanner_name}] POST SQLi test failed: {e}")
        
        # Time-based blind via POST
        time_payloads = get_payloads(
            database=db_type,
            technique=SQLiTechnique.TIME_BLIND,
            evasion_level=2
        )
        
        # Measure baseline POST latency
        try:
            start = time.time()
            await self.client.post(action_url, data=dict(inputs), vuln_type="sqli")
            baseline_latency = time.time() - start
        except Exception:
            baseline_latency = 1.0
        
        for payload in time_payloads[:10]:
            try:
                data = dict(inputs)
                data[target_param] = payload
                
                start = time.time()
                await self.client.post(action_url, data=data, vuln_type="sqli", timeout=12)
                duration = time.time() - start
                
                if duration >= baseline_latency + 4.0:
                    v = Vulnerability(
                        vuln_type="SQL Injection (Time-Based Blind)",
                        url=action_url,
                        severity=Severity.CRITICAL,
                        description=f"Time delay in POST parameter '{target_param}'",
                        evidence=f"Delay: {duration:.2f}s (baseline: {baseline_latency:.2f}s)",
                        param=target_param,
                        payload=payload,
                        extra_data={
                            "technique": "TIME_BASED",
                            "method": "POST",
                            "duration": duration,
                            "baseline": baseline_latency,
                        }
                    )
                    vulns.append(v)
                    self.report_finding(v)
                    return vulns
            except asyncio.TimeoutError:
                v = Vulnerability(
                    vuln_type="SQL Injection (Time-Based Blind)",
                    url=action_url,
                    severity=Severity.CRITICAL,
                    description=f"Request timeout in POST parameter '{target_param}'",
                    evidence=f"Timeout indicates time-based blind SQLi",
                    param=target_param,
                    payload=payload,
                    extra_data={"technique": "TIME_BASED", "method": "POST", "timeout": True}
                )
                vulns.append(v)
                self.report_finding(v)
                return vulns
            except Exception:
                continue
        
        return vulns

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
