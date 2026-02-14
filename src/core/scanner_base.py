"""
V-8 Scanner - Base Scanner and Types.

Base class and types for all scanners.
"""

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class Severity(Enum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Vulnerability:
    """Vulnerability finding."""
    url: str
    vuln_type: str
    param: str = ""
    payload: str = ""
    severity: Severity = Severity.MEDIUM
    confidence: float = 0.8
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    extra_data: Dict[str, Any] = field(default_factory=dict)
    scanner_name: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "type": self.vuln_type,
            "param": self.param,
            "payload": self.payload,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "description": self.description,
            "timestamp": self.timestamp,
            "extra_data": self.extra_data,
            "scanner": self.scanner_name,
        }


class BaseScanner(ABC):
    """
    Base class for all vulnerability scanners.
    """
    
    def __init__(self, config=None, client=None, **kwargs):
        self.config = config
        self.client = client
        self.logger = logging.getLogger(self.__class__.__name__)
        self.on_finding_callback = None
        self.findings: List[Dict[str, Any]] = []
        # Alias: some scanners reference self.settings instead of self.config
        self.settings = config
    
    @property
    def scanner_name(self) -> str:
        """Return the name of the scanner."""
        return self.__class__.__name__.lower().replace("scanner", "")
    
    @abstractmethod
    async def scan(self, target: str, **kwargs) -> list:
        """
        Scan target for vulnerabilities.
        
        Subclasses may accept additional keyword args (e.g. param_list).
        May return List[Vulnerability] or List[Dict] — execute() handles both.
        """
        pass  # Logged above or intentional skip
    
    async def execute(self, target: str, on_finding=None) -> List[Dict]:
        """Execute scan and return findings as dicts."""
        self.on_finding_callback = on_finding
        self.reset_state()
        try:
            results = await self.scan(target)
            
            # Normalize results: accept both List[Vulnerability] and List[Dict]
            findings: List[Dict] = []
            for item in (results or []):
                if isinstance(item, dict):
                    findings.append(item)
                elif hasattr(item, "to_dict"):
                    findings.append(item.to_dict())
            
            # Merge any findings reported via log_result() that weren't in the return
            for f in self.findings:
                if f not in findings:
                    findings.append(f)
            
            return findings
        except Exception as e:
            self.logger.error(f"Scan failed: {e}")
            # Return any findings collected via callbacks before the crash
            return list(self.findings)
    
    def report_finding(self, vulnerability: Vulnerability) -> None:
        """Report a finding immediately if callback is set."""
        if self.on_finding_callback:
            try:
                self.on_finding_callback(vulnerability.to_dict())
            except Exception as e:
                self.logger.error(f"Error in on_finding callback: {e}")
    
    def reset_state(self) -> None:
        """Reset scanner state between scans."""
        self.findings = []

    async def _rate_limit(self, url: str = "") -> None:
        """
        Apply rate limiting between requests.
        
        Args:
            url: Target URL (used for host-specific limiting if needed)
        """
        import asyncio
        # Default: 100ms delay between requests
        await asyncio.sleep(0.1)

    
    def _make_finding(
        self,
        url: str,
        vuln_type: str,
        param: str = "",
        payload: str = "",
        severity: Severity = Severity.MEDIUM,
        evidence: str = "",
    ) -> Vulnerability:
        """Helper to create vulnerability finding."""
        return Vulnerability(
            url=url,
            vuln_type=vuln_type,
            param=param,
            payload=payload,
            severity=severity,
            evidence=evidence,
            scanner_name=self.scanner_name
        )

    async def _cached_request(self, url, param, payload, method="GET"):
        """
        Execute a request with caching (placeholder for now, wraps resilient_request).
        Used by subclasses like IDORScanner, LFIScanner.
        """
        from src.utils.http_utils import resilient_request, get_headers
        
        headers = get_headers(deterministic=True)
        request_kwargs = {"headers": headers}
        
        params = {param: payload}
        data = {param: payload} if method == "POST" else None
        
        if method == "GET":
            request_kwargs["params"] = params
        elif method == "POST":
            request_kwargs["data"] = data
            
        return await resilient_request(
            self.client,
            method,
            url,
            log=self.logger,
            **request_kwargs
        )

    async def log_result(
        self,
        section: str,
        url: str,
        param: str,
        payload: str,
        evidence: str,
        method: str = "GET",
        severity: str = "Medium",
        confirmed: bool = False,
        description: str = "",
        extra: Dict[str, Any] = None,
        extra_fields: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """
        Log a vulnerability finding.
        Compatible with legacy scanner calls.
        """
        vuln = Vulnerability(
            url=url,
            vuln_type=section.upper(),
            param=param or "",
            payload=payload or "",
            severity=Severity(severity.lower()) if severity.lower() in [s.value for s in Severity] else Severity.MEDIUM,
            evidence=evidence,
            description=description,
            extra_data=extra or {},
            scanner_name=self.scanner_name
        )
        self.report_finding(vuln)
        finding_dict = vuln.to_dict()
        self.findings.append(finding_dict)
        return finding_dict

__all__ = ["BaseScanner", "Vulnerability", "Severity"]
