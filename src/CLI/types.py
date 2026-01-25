"""
CLI Types & Constants
"""

from enum import Enum

class CLIMode(Enum):
    SCAN = "scan"
    PROFILE = "profile"
    ANALYZE = "analyze"
    BRAIN = "brain"

class DashboardTheme(Enum):
    DEFAULT = "default"
    CYBER = "cyber"
    STEALTH = "stealth"
    MINIMAL = "minimal"
