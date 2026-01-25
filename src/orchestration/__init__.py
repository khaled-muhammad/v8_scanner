"""
Orchestration Module - Scan Coordination.
"""

from .types import ScanPhase, ScanProgress, ScanResult
from .scanner_loader import load_scanners, create_scanner, SCANNER_MAP

# Lazy import to avoid circular dependency
def get_orchestrator():
    from .orchestrator import ScanOrchestrator
    return ScanOrchestrator

__all__ = [
    "ScanPhase",
    "ScanProgress",
    "ScanResult",
    "load_scanners",
    "create_scanner",
    "SCANNER_MAP",
    "get_orchestrator",
]
