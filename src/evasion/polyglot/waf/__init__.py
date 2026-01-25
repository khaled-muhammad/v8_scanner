"""
WAF Module - Detection, Fingerprinting, and Bypass

Components:
- fingerprint: Detect WAF type (25+ WAFs)
- bypass: WAF-specific bypass profiles
- adaptive: Intelligent bypass engine

Author: V-8 Security Research Team
"""

from .fingerprint import (
    WAFVendor,
    WAFFingerprint,
    WAFFingerprinter,
    WAF_SIGNATURES,
    get_waf_fingerprinter,
)

from .bypass import (
    WAFBypassProfile,
    WAF_PROFILES,
    get_bypass_profile,
    get_techniques_for_waf,
    get_chains_for_waf,
)

from .adaptive import (
    BypassAttempt,
    BypassResult,
    AdaptiveBypass,
    get_adaptive_bypass,
)


# Count supported WAFs
WAF_COUNT = len([v for v in WAFVendor if v not in (WAFVendor.UNKNOWN, WAFVendor.NONE)])


__all__ = [
    # Fingerprinting
    'WAFVendor', 'WAFFingerprint', 'WAFFingerprinter',
    'WAF_SIGNATURES', 'get_waf_fingerprinter',
    
    # Bypass profiles
    'WAFBypassProfile', 'WAF_PROFILES',
    'get_bypass_profile', 'get_techniques_for_waf', 'get_chains_for_waf',
    
    # Adaptive bypass
    'BypassAttempt', 'BypassResult', 'AdaptiveBypass', 'get_adaptive_bypass',
    
    # Stats
    'WAF_COUNT',
]
