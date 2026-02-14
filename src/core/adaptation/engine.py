"""
Adaptation Engine - Hybrid rule-based + AI-driven tactical brain.

When AI Brain is available, uses LLM to analyze WAF blocks and suggest
intelligent bypasses. Falls back to rule-based logic otherwise.

Author: V-8 Security Research Team
"""

import logging
from typing import Dict, Any, List, Optional

from src.core.adaptation.types import AdaptationAction, AdaptationSignal, TacticalStrategy
from src.core.adaptation.rules import AdaptationRules, EvasionThresholds

logger = logging.getLogger(__name__)


class AdaptationEngine:
    """
    Hybrid adaptation engine: rule-based + optional AI analysis.
    """

    def __init__(self):
        self._rules = AdaptationRules()
        self._history: Dict[str, Any] = {}
        self._blocked_responses: List[Dict[str, Any]] = []
        self._ai_brain = None  # Set externally by orchestrator
        logger.info("[AdaptationEngine] Initialized")

    def set_brain(self, brain) -> None:
        """Inject AI Brain for intelligent adaptation."""
        self._ai_brain = brain
        if brain:
            logger.info("[AdaptationEngine] AI Brain connected -- hybrid mode active")

    def record_block(self, url: str, status_code: int, headers: Dict, body: str, payload: str) -> None:
        """Record a WAF-blocked response for AI analysis."""
        self._blocked_responses.append({
            "url": url,
            "status_code": status_code,
            "headers": dict(headers) if headers else {},
            "body": body[:1000] if body else "",
            "payload": payload[:200] if payload else "",
        })
        # Keep last 20
        self._blocked_responses = self._blocked_responses[-20:]

    def analyze(self, stats: Dict[str, Any], target_url: str) -> Optional[AdaptationSignal]:
        """
        Analyze current statistics and recommend adaptation.
        Uses rule-based logic (AI analysis is triggered separately via analyze_with_ai).
        """
        waf_blocks = stats.get("waf_blocks", 0)
        rate_limits = stats.get("rate_limits", 0)
        success_rate = stats.get("success_rate", 1.0)
        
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

        # 3. Check for Escalation (Depth Increase)
        if self._rules.should_escalate(waf_blocks, EvasionThresholds.ESCALATION_TRIGGER):
            return AdaptationSignal(
                action=AdaptationAction.ESCALATE,
                new_depth=5,
                reason=f"WAF pressure detected ({waf_blocks} blocks)",
                target_url=target_url
            )

        # 4. Low success rate -> escalate evasion
        if success_rate < 0.3 and waf_blocks > 0:
            return AdaptationSignal(
                action=AdaptationAction.ESCALATE,
                new_depth=7,
                reason=f"Very low success rate ({success_rate:.0%}) with WAF blocks",
                target_url=target_url
            )

        return None

    async def analyze_with_ai(self, target_url: str) -> Optional[Dict[str, Any]]:
        """
        Use AI Brain to analyze blocked responses and suggest bypass techniques.
        Returns WAF analysis dict or None.
        """
        if not self._ai_brain or not self._blocked_responses:
            return None
        try:
            analysis = await self._ai_brain.analyze_waf_blocks(self._blocked_responses)
            if analysis.waf_product != "unknown":
                logger.info(
                    f"[AdaptationEngine] AI identified WAF: {analysis.waf_product} "
                    f"(confidence: {analysis.confidence:.0%})"
                )
                return {
                    "waf_product": analysis.waf_product,
                    "confidence": analysis.confidence,
                    "bypass_techniques": analysis.bypass_techniques,
                    "recommended_evasion_level": analysis.recommended_evasion_level,
                    "payload_mutations": analysis.payload_mutations,
                }
        except Exception as e:
            logger.warning(f"[AdaptationEngine] AI analysis failed: {e}")
        return None

    def log_decision(self, signal: AdaptationSignal):
        """Log decision for reporting/debugging."""
        logger.info(
            f"[AdaptationEngine] DECISION: {signal.action.value} on {signal.target_url} "
            f"REASON: {signal.reason}"
        )
