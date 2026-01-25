"""
Adaptation Types - Shared types for the Autonomous Adaptation Engine.

Author: V-8 Security Research Team
"""

from enum import Enum
from dataclasses import dataclass
from typing import Optional


class AdaptationAction(Enum):
    """Actions the adaptation engine can recommend."""
    NONE = "none"
    ESCALATE = "escalate"           # Increase mutation depth
    DEESCALATE = "deescalate"       # Decrease mutation depth (rare)
    SHIFT_TECHNIQUE = "shift"       # Switch to a different evasion technique
    THROTTLE = "throttle"           # Increase delay between requests
    RESET = "reset"                 # Reset block counts


class TacticalStrategy(Enum):
    """High-level tactical strategies."""
    STANDARD = "standard"
    AGGRESSIVE = "aggressive"       # High mutation depth, low delay
    STEALTH = "stealth"             # Higher delay, smart headers
    CHAOS = "chaos"                 # High entropy, experimental techniques


@dataclass
class AdaptationSignal:
    """A signal emitted by the engine to update client/scanner configuration."""
    action: AdaptationAction
    new_strategy: Optional[TacticalStrategy] = None
    new_depth: Optional[int] = None
    new_delay: Optional[float] = None
    reason: str = ""
    target_url: str = ""
