"""
Reasoning trace capture and optional terminal streaming.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List


@dataclass
class ReasoningEvent:
    phase: str
    text: str
    kind: str = "thinking"
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


class ReasoningTrace:
    """
    Collects AI reasoning events and optionally prints them live.

    kind values:
      - thinking
      - conclusion
      - confirmed
      - dismissed
      - chain
    """

    COLORS: Dict[str, str] = {
        "thinking": "\033[90m",
        "conclusion": "\033[96m",
        "confirmed": "\033[91m",
        "dismissed": "\033[92m",
        "chain": "\033[95m",
    }
    RESET = "\033[0m"

    def __init__(self, enabled: bool = True, stream_to_console: bool = True):
        self.enabled = enabled
        self.stream_to_console = stream_to_console
        self._events: List[ReasoningEvent] = []

    def add(self, phase: str, text: str, kind: str = "thinking") -> None:
        if not self.enabled:
            return
        event = ReasoningEvent(phase=phase, text=text, kind=kind)
        self._events.append(event)
        if self.stream_to_console:
            color = self.COLORS.get(kind, "")
            print(f"{color}[CORTEX:{phase}] {text}{self.RESET}")

    def add_chunk(self, phase: str, chunk: str) -> None:
        if not self.enabled or not chunk:
            return
        self.add(phase=phase, text=chunk, kind="thinking")

    def to_dict(self) -> Dict:
        return {
            "event_count": len(self._events),
            "events": [
                {
                    "phase": e.phase,
                    "kind": e.kind,
                    "text": e.text,
                    "timestamp": e.timestamp,
                }
                for e in self._events
            ],
        }

