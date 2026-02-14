"""
Orchestration Types - Data classes and enums.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ScanPhase(Enum):
    """Scan execution phases."""
    INIT = "init"
    DISCOVERY = "discovery"
    SCANNING = "scanning"
    REPORTING = "reporting"
    COMPLETE = "complete"
    ABORTED = "aborted"


@dataclass
class ScanProgress:
    """Real-time scan progress."""
    phase: ScanPhase = ScanPhase.INIT
    total_urls: int = 0
    scanned_urls: int = 0
    total_findings: int = 0
    active_tasks: int = 0
    elapsed_seconds: float = 0.0
    # Scanner-level granularity
    total_scans: int = 0        # total_urls × num_scanners
    completed_scans: int = 0    # individual scanner runs completed
    current_scanner: str = ""   # e.g. "sqli", "xss"
    
    @property
    def progress_percent(self) -> float:
        if self.total_scans == 0:
            # Fallback to URL-level
            if self.total_urls == 0:
                return 0.0
            return (self.scanned_urls / self.total_urls) * 100
        return (self.completed_scans / self.total_scans) * 100
    
    @property
    def scans_per_second(self) -> float:
        if self.elapsed_seconds == 0:
            return 0.0
        return self.completed_scans / self.elapsed_seconds


@dataclass
class ScanResult:
    """Final scan result."""
    target: str
    findings: List[Dict[str, Any]]
    urls_crawled: int
    urls_scanned: int
    duration_seconds: float
    aborted: bool = False
    error: Optional[str] = None
    # V-8 Pro enrichment metadata
    fingerprint: Optional[Dict[str, Any]] = None
    evidence_summary: Optional[Dict[str, Any]] = None
    scan_profile: Optional[str] = None
    
    @property
    def findings_count(self) -> int:
        return len(self.findings)
    
    @property
    def severity_breakdown(self) -> Dict[str, int]:
        """Count findings by CVSS severity."""
        counts: Dict[str, int] = {}
        for f in self.findings:
            sev = f.get("cvss_severity", f.get("severity", "unknown")).lower()
            counts[sev] = counts.get(sev, 0) + 1
        return counts


__all__ = ["ScanPhase", "ScanProgress", "ScanResult"]
