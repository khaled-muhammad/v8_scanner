"""
Polyglot Mutation Engine Package

Modular structure with per-vulnerability folders for easy development.

Structure:
    polyglot/
    ├── sqli/           # SQL Injection payloads
    ├── xss/            # Cross-Site Scripting payloads
    ├── rce/            # Remote Code Execution payloads
    ├── lfi/            # Local File Inclusion payloads
    ├── ssrf/           # Server-Side Request Forgery payloads
    ├── idor/           # Insecure Direct Object Reference payloads
    ├── csrf/           # Cross-Site Request Forgery payloads
    ├── jwt/            # JSON Web Token payloads
    ├── open_redirect/  # Open Redirect payloads
    ├── header_injection/ # HTTP Header Injection payloads
    ├── bac/            # Broken Access Control payloads
    ├── context/        # Context Detection & Selection (NEW)
    ├── engine.py       # Core mutation engine
    ├── payloads.py     # Payload registry
    ├── waf_rules.py    # WAF bypass rules
    └── types.py        # Types & Enums

Author: V-8 Security Research Team
"""

# Core types
from .types import VulnerabilityType, MutationResult

# Payload registry
from .payloads import (
    get_payloads_for_type,
    get_category_payloads,
    SQLI_PAYLOADS, XSS_PAYLOADS, RCE_PAYLOADS, LFI_PAYLOADS,
    SSRF_PAYLOADS, IDOR_PAYLOADS, CSRF_PAYLOADS, JWT_PAYLOADS,
    OPEN_REDIRECT_PAYLOADS, HEADER_INJECTION_PAYLOADS, BAC_PAYLOADS,
)

# Core engine
from .engine import PolyglotMutationEngine, get_polyglot_engine

# Context-Aware System (Phase 2)
from .context import (
    ContextDetector, ContextAwareSelector, TargetContext,
    BackendLanguage, DatabaseType, Framework, WAFType, ServerType,
    get_context_detector, get_context_selector,
)

# Backward compatibility
AIPayloadEngine = PolyglotMutationEngine


__all__ = [
    # Engine
    'PolyglotMutationEngine', 'get_polyglot_engine',
    
    # Types
    'VulnerabilityType', 'MutationResult',
    
    # Payload functions
    'get_payloads_for_type', 'get_category_payloads',
    
    # Raw payloads
    'SQLI_PAYLOADS', 'XSS_PAYLOADS', 'RCE_PAYLOADS', 'LFI_PAYLOADS',
    'SSRF_PAYLOADS', 'IDOR_PAYLOADS', 'CSRF_PAYLOADS', 'JWT_PAYLOADS',
    'OPEN_REDIRECT_PAYLOADS', 'HEADER_INJECTION_PAYLOADS', 'BAC_PAYLOADS',
    
    # Context-Aware (Phase 2)
    'ContextDetector', 'ContextAwareSelector', 'TargetContext',
    'BackendLanguage', 'DatabaseType', 'Framework', 'WAFType', 'ServerType',
    'get_context_detector', 'get_context_selector',
    
    # Backward compatibility
    'AIPayloadEngine',
]

__version__ = '3.2.0-context-aware'

