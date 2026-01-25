"""
Scan Statistics - Comprehensive scan metrics and reporting.

Tracks all aspects of scan execution:
- Timing (duration, per-scanner)
- Coverage (URLs, parameters, payloads)
- Results (vulnerabilities by severity)
- Errors (by type, with context)
- Performance (requests/second, blocks)

Author: V-8 Security Research Team
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class ScanPhase(Enum):
    """Phases of scan execution."""
    INITIALIZING = "initializing"
    DISCOVERY = "discovery"
    SCANNING = "scanning"
    REPORTING = "reporting"
    COMPLETED = "completed"
    ABORTED = "aborted"
    ERROR = "error"


@dataclass
class TimingStats:
    """Timing statistics for a scan component."""
    name: str
    start_time: float = 0.0
    end_time: float = 0.0
    total_requests: int = 0
    total_payloads: int = 0
    
    @property
    def duration(self) -> float:
        """Duration in seconds."""
        if self.end_time and self.start_time:
            return self.end_time - self.start_time
        return 0.0
    
    @property
    def requests_per_second(self) -> float:
        """Requests per second."""
        if self.duration > 0:
            return self.total_requests / self.duration
        return 0.0


@dataclass
class VulnerabilityStats:
    """Vulnerability statistics."""
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    
    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.info
    
    def add(self, severity: str):
        """Add a vulnerability by severity."""
        severity_lower = severity.lower()
        if severity_lower == "critical":
            self.critical += 1
        elif severity_lower == "high":
            self.high += 1
        elif severity_lower == "medium":
            self.medium += 1
        elif severity_lower == "low":
            self.low += 1
        else:
            self.info += 1


@dataclass
class ErrorStats:
    """Error statistics with categorization."""
    timeouts: int = 0
    connection_errors: int = 0
    ssl_errors: int = 0
    waf_blocks: int = 0
    rate_limits: int = 0
    server_errors: int = 0
    other_errors: int = 0
    
    # Error details
    error_messages: List[str] = field(default_factory=list)
    
    @property
    def total(self) -> int:
        return (self.timeouts + self.connection_errors + self.ssl_errors +
                self.waf_blocks + self.rate_limits + self.server_errors + self.other_errors)
    
    def add_error(self, error_type: str, message: str = ""):
        """Add an error by type."""
        error_type_lower = error_type.lower()
        
        if "timeout" in error_type_lower:
            self.timeouts += 1
        elif "connection" in error_type_lower or "conn" in error_type_lower:
            self.connection_errors += 1
        elif "ssl" in error_type_lower or "tls" in error_type_lower:
            self.ssl_errors += 1
        elif "waf" in error_type_lower or "block" in error_type_lower:
            self.waf_blocks += 1
        elif "rate" in error_type_lower or "limit" in error_type_lower:
            self.rate_limits += 1
        elif "server" in error_type_lower or "500" in error_type_lower:
            self.server_errors += 1
        else:
            self.other_errors += 1
        
        if message and len(self.error_messages) < 100:  # Cap at 100
            self.error_messages.append(f"[{error_type}] {message[:200]}")


@dataclass
class CoverageStats:
    """Coverage statistics."""
    urls_discovered: int = 0
    urls_scanned: int = 0
    parameters_found: int = 0
    parameters_tested: int = 0
    payloads_sent: int = 0
    payloads_successful: int = 0  # Got response
    payloads_blocked: int = 0
    
    # Scanner breakdown
    scanner_coverage: Dict[str, int] = field(default_factory=dict)
    
    @property
    def scan_coverage_percent(self) -> float:
        """Percentage of discovered URLs that were scanned."""
        if self.urls_discovered > 0:
            return (self.urls_scanned / self.urls_discovered) * 100
        return 0.0
    
    @property
    def payload_success_rate(self) -> float:
        """Percentage of payloads that got responses."""
        if self.payloads_sent > 0:
            return (self.payloads_successful / self.payloads_sent) * 100
        return 0.0


@dataclass
class ScanStatistics:
    """
    Comprehensive scan statistics.
    
    Provides complete visibility into scan execution.
    """
    # Identification
    scan_id: str = ""
    target: str = ""
    
    # Timing
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
    phase: ScanPhase = ScanPhase.INITIALIZING
    
    # Sub-stats
    vulnerabilities: VulnerabilityStats = field(default_factory=VulnerabilityStats)
    errors: ErrorStats = field(default_factory=ErrorStats)
    coverage: CoverageStats = field(default_factory=CoverageStats)
    
    # Scanner timing
    scanner_timings: Dict[str, TimingStats] = field(default_factory=dict)
    
    # WAF info
    detected_waf: Optional[str] = None
    waf_confidence: float = 0.0
    
    # Request stats
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    
    @property
    def duration(self) -> float:
        """Total scan duration in seconds."""
        end = self.end_time or time.time()
        return end - self.start_time
    
    @property
    def duration_formatted(self) -> str:
        """Formatted duration string."""
        d = self.duration
        if d < 60:
            return f"{d:.1f}s"
        elif d < 3600:
            return f"{d/60:.1f}m"
        else:
            return f"{d/3600:.1f}h"
    
    @property
    def requests_per_second(self) -> float:
        """Overall requests per second."""
        if self.duration > 0:
            return self.total_requests / self.duration
        return 0.0
    
    @property
    def success_rate(self) -> float:
        """Request success rate percentage."""
        if self.total_requests > 0:
            return (self.successful_requests / self.total_requests) * 100
        return 0.0
    
    def start_scanner(self, scanner_name: str):
        """Mark scanner as started."""
        self.scanner_timings[scanner_name] = TimingStats(
            name=scanner_name,
            start_time=time.time()
        )
    
    def end_scanner(self, scanner_name: str, requests: int = 0, payloads: int = 0):
        """Mark scanner as completed."""
        if scanner_name in self.scanner_timings:
            self.scanner_timings[scanner_name].end_time = time.time()
            self.scanner_timings[scanner_name].total_requests = requests
            self.scanner_timings[scanner_name].total_payloads = payloads
    
    def add_vulnerability(self, finding: Any, vuln_type: str = ""):
        """Record a discovered vulnerability (handles objects, dicts, or severity strings)."""
        severity = "info"
        
        # 1. Handle Dictionary
        if isinstance(finding, dict):
            severity = finding.get("severity", "info")
            if not vuln_type:
                vuln_type = finding.get("type") or finding.get("vuln_type", "")
                
        # 2. Handle Vulnerability Object (or similar)
        elif hasattr(finding, "severity"):
            severity = finding.severity
            # Handle Enum if applicable
            if hasattr(severity, "value"):
                severity = severity.value
            if not vuln_type and hasattr(finding, "vuln_type"):
                vuln_type = finding.vuln_type

        # 3. Handle String (Legacy: finding is severity)
        elif isinstance(finding, str):
            severity = finding
            
        # Add to stats
        if hasattr(severity, "lower"):
            self.vulnerabilities.add(severity)
        else:
            self.vulnerabilities.add(str(severity))
            
        logger.info(f"[Stats] Vulnerability found: {severity} - {vuln_type}")
    
    def add_request(self, success: bool = True):
        """Record a request."""
        self.total_requests += 1
        if success:
            self.successful_requests += 1
        else:
            self.failed_requests += 1
    
    def add_error(self, error_type: str, message: str = ""):
        """Record an error."""
        self.errors.add_error(error_type, message)
    
    def set_phase(self, phase: ScanPhase):
        """Update scan phase."""
        self.phase = phase
        logger.debug(f"[Stats] Phase: {phase.value}")
    
    def finalize(self):
        """Finalize statistics."""
        self.end_time = time.time()
        if self.phase not in (ScanPhase.ABORTED, ScanPhase.ERROR):
            self.phase = ScanPhase.COMPLETED
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "phase": self.phase.value,
            "duration": self.duration,
            "duration_formatted": self.duration_formatted,
            "start_time": datetime.fromtimestamp(self.start_time).isoformat(),
            "end_time": datetime.fromtimestamp(self.end_time).isoformat() if self.end_time else None,
            "vulnerabilities": {
                "critical": self.vulnerabilities.critical,
                "high": self.vulnerabilities.high,
                "medium": self.vulnerabilities.medium,
                "low": self.vulnerabilities.low,
                "info": self.vulnerabilities.info,
                "total": self.vulnerabilities.total,
            },
            "errors": {
                "timeouts": self.errors.timeouts,
                "connection_errors": self.errors.connection_errors,
                "ssl_errors": self.errors.ssl_errors,
                "waf_blocks": self.errors.waf_blocks,
                "rate_limits": self.errors.rate_limits,
                "server_errors": self.errors.server_errors,
                "total": self.errors.total,
            },
            "coverage": {
                "urls_discovered": self.coverage.urls_discovered,
                "urls_scanned": self.coverage.urls_scanned,
                "parameters_tested": self.coverage.parameters_tested,
                "payloads_sent": self.coverage.payloads_sent,
                "scan_coverage_percent": self.coverage.scan_coverage_percent,
            },
            "requests": {
                "total": self.total_requests,
                "successful": self.successful_requests,
                "failed": self.failed_requests,
                "success_rate": self.success_rate,
                "requests_per_second": self.requests_per_second,
            },
            "waf": {
                "detected": self.detected_waf,
                "confidence": self.waf_confidence,
            },
            "scanner_timings": {
                name: {
                    "duration": t.duration,
                    "requests": t.total_requests,
                    "payloads": t.total_payloads,
                    "rps": t.requests_per_second,
                }
                for name, t in self.scanner_timings.items()
            },
        }
    
    def summary(self) -> str:
        """Generate human-readable summary."""
        lines = [
            f"╔═══════════════════════════════════════════════════════╗",
            f"║              SCAN STATISTICS SUMMARY                  ║",
            f"╠═══════════════════════════════════════════════════════╣",
            f"║ Target: {self.target[:45]:45} ║",
            f"║ Duration: {self.duration_formatted:44} ║",
            f"║ Phase: {self.phase.value:46} ║",
            f"╠═══════════════════════════════════════════════════════╣",
            f"║ VULNERABILITIES                                       ║",
            f"║   Critical: {self.vulnerabilities.critical:<5}  High: {self.vulnerabilities.high:<5}  Medium: {self.vulnerabilities.medium:<5}   ║",
            f"║   Low: {self.vulnerabilities.low:<5}       Info: {self.vulnerabilities.info:<5}  Total: {self.vulnerabilities.total:<5}    ║",
            f"╠═══════════════════════════════════════════════════════╣",
            f"║ REQUESTS                                              ║",
            f"║   Total: {self.total_requests:<8} Success: {self.successful_requests:<8} Failed: {self.failed_requests:<7}║",
            f"║   Rate: {self.requests_per_second:.1f} req/s                                ║",
            f"╠═══════════════════════════════════════════════════════╣",
            f"║ ERRORS                                                ║",
            f"║   WAF Blocks: {self.errors.waf_blocks:<5} Rate Limits: {self.errors.rate_limits:<5} Timeouts: {self.errors.timeouts:<4}║",
            f"╠═══════════════════════════════════════════════════════╣",
            f"║ COVERAGE                                              ║",
            f"║   URLs: {self.coverage.urls_scanned}/{self.coverage.urls_discovered}   Params: {self.coverage.parameters_tested}   Payloads: {self.coverage.payloads_sent:<6}║",
            f"╚═══════════════════════════════════════════════════════╝",
        ]
        return "\n".join(lines)


def create_scan_statistics(target: str, scan_id: str = "") -> ScanStatistics:
    """Create a new scan statistics instance."""
    import uuid
    return ScanStatistics(
        scan_id=scan_id or str(uuid.uuid4())[:8],
        target=target,
    )


__all__ = [
    'ScanPhase',
    'TimingStats',
    'VulnerabilityStats',
    'ErrorStats',
    'CoverageStats',
    'ScanStatistics',
    'create_scan_statistics',
]
