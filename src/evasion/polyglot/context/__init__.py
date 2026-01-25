"""
Context Module - Enterprise-Grade Context Detection & Payload Selection

Provides:
- TargetContext: Complete environment detection
- ContextDetector: Detects backend, database, WAF, framework
- ContextAwareSelector: Intelligent payload selection

Author: V-8 Security Research Team
"""

from .detector import (
    BackendLanguage,
    DatabaseType,
    Framework,
    WAFType,
    ServerType,
    TargetContext,
    ContextDetector,
    get_context_detector,
)

from .selector import (
    PayloadScore,
    ContextAwareSelector,
    get_context_selector,
)


__all__ = [
    # Enums
    'BackendLanguage', 'DatabaseType', 'Framework', 'WAFType', 'ServerType',
    # Data classes
    'TargetContext', 'PayloadScore',
    # Classes
    'ContextDetector', 'ContextAwareSelector',
    # Factory functions
    'get_context_detector', 'get_context_selector',
]
