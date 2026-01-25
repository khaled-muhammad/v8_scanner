"""
Adaptation Engine - The central "Brain" that processes stats and emits signals.

Author: V-8 Security Research Team
"""

import logging
from typing import Dict, Any, Optional

from src.core.adaptation.types import AdaptationAction, AdaptationSignal, TacticalStrategy
from src.core.adaptation.rules import AdaptationRules, EvasionThresholds

logger = logging.getLogger(__name__)


class AdaptationEngine:
    """
    Core engine that analyzes scanner feedback and decides on tactical shifts.
    """

    def __init__(self):
        self._rules = AdaptationRules()
        self._history: Dict[str, Any] = {}
        logger.info("[AdaptationEngine] Initialized logic-based brain")

    def analyze(self, stats: Dict[str, Any], target_url: str) -> Optional[AdaptationSignal]:
        """
        Analyze current statistics for a specific target and recommend adaptation.
        
        Args:
            stats: Current statistics from SmartClient/ScanOrchestrator
            target_url: The URL being analyzed
            
        Returns:
            AdaptationSignal if a change is needed, else None
        """
        waf_blocks = stats.get("waf_blocks", 0)
        rate_limits = stats.get("rate_limits", 0)
        
        # 1. Check for Rate Limiting (Priority)
        if self._rules.should_throttle(rate_limits):
            return AdaptationSignal(
                action=AdaptationAction.THROTTLE,
                new_delay=EvasionThresholds.STEALTH_DELAY_INCREMENT,
                reason="High Rate-Limit detected (429s)",
                target_url=target_url
            )

        # 2. Check for WAF Blocks (Technique Rotation)
        if waf_blocks >= EvasionThresholds.ROTATION_TRIGGER:
            return AdaptationSignal(
                action=AdaptationAction.SHIFT_TECHNIQUE,
                new_strategy=TacticalStrategy.STEALTH,
                reason=f"Current technique 'burned' after {waf_blocks} blocks",
                target_url=target_url
            )

        # 3. Check for Escaltion (Depth Increase)
        if self._rules.should_escalate(waf_blocks, EvasionThresholds.ESCALATION_TRIGGER):
            return AdaptationSignal(
                action=AdaptationAction.ESCALATE,
                new_depth=5,  # Level up
                reason=f"WAF pressure detected ({waf_blocks} blocks)",
                target_url=target_url
            )

        return None

    def log_decision(self, signal: AdaptationSignal):
        """Log decision for ISEF reporting/debugging."""
        logger.info(
            f"[AdaptationEngine] DECISION: {signal.action.value} on {signal.target_url} "
            f"REASON: {signal.reason}"
        )
