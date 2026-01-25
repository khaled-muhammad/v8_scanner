"""
Feedback Store - Learns from successful WAF bypasses.

Stores and retrieves successful evasion patterns per WAF type.
Part of the Intelligent Evasion System (Week 1).

Author: V-8 Security Research Team
"""

import logging
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class EvasionResult:
    """Result of an evasion attempt."""
    waf_type: str
    technique: str
    payload: str
    success: bool
    response_code: int
    timestamp: float = field(default_factory=time.time)
    
    def __hash__(self):
        return hash((self.waf_type, self.technique, self.payload))


class FeedbackStore:
    """
    Stores and retrieves successful evasion patterns.
    
    Learns from each scan session to prioritize techniques
    that have worked against specific WAFs.
    
    Usage:
        store = FeedbackStore()
        store.record(EvasionResult(waf_type="cloudflare", technique="unicode_escape", ...))
        best = store.get_best_techniques("cloudflare")
    """
    
    def __init__(self, max_history: int = 1000):
        """Initialize the feedback store."""
        self.max_history = max_history
        
        # {waf_type: {technique: [success_count, total_count]}}
        self._stats: Dict[str, Dict[str, List[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0]))
        
        # Recent history for analysis
        self._history: List[EvasionResult] = []
        
        logger.info("[FeedbackStore] Initialized")
    
    def record(self, result: EvasionResult) -> None:
        """Record an evasion attempt result."""
        waf = result.waf_type.lower()
        technique = result.technique
        
        # Update stats
        self._stats[waf][technique][1] += 1  # Total
        if result.success:
            self._stats[waf][technique][0] += 1  # Success
        
        # Add to history
        self._history.append(result)
        if len(self._history) > self.max_history:
            self._history.pop(0)
        
        logger.debug(f"[FeedbackStore] Recorded: {waf}/{technique} = {'✓' if result.success else '✗'}")
    
    def get_best_techniques(self, waf_type: str, top_n: int = 5) -> List[str]:
        """Get the best techniques for a WAF based on success rate."""
        waf = waf_type.lower()
        
        if waf not in self._stats:
            return []
        
        # Calculate success rates
        rates: List[Tuple[str, float]] = []
        for technique, counts in self._stats[waf].items():
            success, total = counts
            if total > 0:
                rate = success / total
                rates.append((technique, rate))
        
        # Sort by rate descending
        rates.sort(key=lambda x: x[1], reverse=True)
        
        # Return top N technique names
        return [t[0] for t in rates[:top_n]]
    
    def get_success_rate(self, waf_type: str, technique: str) -> float:
        """Get success rate for a specific WAF/technique combo."""
        waf = waf_type.lower()
        
        if waf not in self._stats or technique not in self._stats[waf]:
            return 0.0
        
        success, total = self._stats[waf][technique]
        return success / total if total > 0 else 0.0
    
    def get_block_count(self, waf_type: str) -> int:
        """Get total number of blocks for a WAF type."""
        waf = waf_type.lower()
        
        if waf not in self._stats:
            return 0
        
        total_failures = 0
        for counts in self._stats[waf].values():
            success, total = counts
            total_failures += (total - success)
        
        return total_failures
    
    def get_stats_summary(self) -> Dict[str, Dict[str, float]]:
        """Get summary statistics."""
        summary = {}
        for waf, techniques in self._stats.items():
            summary[waf] = {}
            for technique, counts in techniques.items():
                success, total = counts
                summary[waf][technique] = success / total if total > 0 else 0.0
        return summary
    
    def clear(self) -> None:
        """Clear all stored data."""
        self._stats.clear()
        self._history.clear()
        logger.info("[FeedbackStore] Cleared")


# Singleton instance
_feedback_store: Optional[FeedbackStore] = None


def get_feedback_store() -> FeedbackStore:
    """Get or create feedback store singleton."""
    global _feedback_store
    if _feedback_store is None:
        _feedback_store = FeedbackStore()
    return _feedback_store


__all__ = ['EvasionResult', 'FeedbackStore', 'get_feedback_store']
