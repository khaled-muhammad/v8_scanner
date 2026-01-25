"""
Adaptation Rules - Heuristic logic for deciding when and how to adapt.

Author: V-8 Security Research Team
"""

from typing import Dict, List
from src.core.adaptation.types import AdaptationAction, TacticalStrategy


class AdaptationRules:
    """
    Collection of heuristic rules for the adaptation engine.
    """

    @staticmethod
    def should_escalate(block_count: int, threshold: int = 3) -> bool:
        """Escalate evasion depth if blocks exceed threshold."""
        return block_count >= threshold

    @staticmethod
    def is_technique_burned(success_count: int, block_count: int) -> bool:
        """A technique is 'burned' if it has a high failure rate."""
        total = success_count + block_count
        if total < 5:  # Need minimum samples
            return False
        return (block_count / total) > 0.6  # 60% block rate means it's burned

    @staticmethod
    def should_throttle(rate_limit_count: int, threshold: int = 2) -> bool:
        """Throttle if we see multiple 429 errors."""
        return rate_limit_count >= threshold

    @staticmethod
    def select_next_strategy(current: TacticalStrategy, blocks: int) -> TacticalStrategy:
        """Decide on a new high-level strategy based on current pressure."""
        if blocks > 5:
            return TacticalStrategy.STEALTH
        if blocks > 2:
            return TacticalStrategy.AGGRESSIVE
        return TacticalStrategy.STANDARD


class EvasionThresholds:
    """Configurable thresholds for adaptation."""
    ESCALATION_TRIGGER = 3
    ROTATION_TRIGGER = 5
    STEALTH_DELAY_INCREMENT = 1.5
    MAX_DEPTH = 8
