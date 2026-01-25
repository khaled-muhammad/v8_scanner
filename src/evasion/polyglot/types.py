"""
Polyglot Mutation Engine - Types & Enums

Core types and enums used across the engine.

Author: V-8 Security Research Team
"""

from enum import Enum
from dataclasses import dataclass
from typing import List, Optional


class VulnerabilityType(Enum):
    """Vulnerability types for context-aware mutation (All 11 Scanner Types)."""
    SQLI = "sqli"
    XSS = "xss"
    RCE = "rce"
    LFI = "lfi"
    SSRF = "ssrf"
    IDOR = "idor"
    CSRF = "csrf"
    JWT = "jwt"
    OPEN_REDIRECT = "open_redirect"
    HEADER_INJECTION = "header_injection"
    BAC = "bac"  # Broken Access Control
    XXE = "xxe"
    SSTI = "ssti"
    GENERIC = "generic"


@dataclass
class MutationResult:
    """Result of a mutation operation."""
    payloads: List[str]
    techniques_applied: List[str]
    base_payload: str
    vuln_type: str
    waf_type: Optional[str] = None


__all__ = ['VulnerabilityType', 'MutationResult']
