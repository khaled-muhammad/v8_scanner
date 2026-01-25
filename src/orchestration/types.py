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
    
    @property
    def progress_percent(self) -> float:
        if self.total_urls == 0:
            return 0.0
        return (self.scanned_urls / self.total_urls) * 100
    
    @property
    def urls_per_second(self) -> float:
        if self.elapsed_seconds == 0:
            return 0.0
        return self.scanned_urls / self.elapsed_seconds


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
    
    @property
    def findings_count(self) -> int:
        return len(self.findings)


__all__ = ["ScanPhase", "ScanProgress", "ScanResult"]
