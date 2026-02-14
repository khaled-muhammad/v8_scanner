"""
V-8 Scan Profiles — Pre-configured scan presets for different engagement types.

Usage:
    from src.core.scan_profiles import apply_profile
    config = ScannerConfig(target_url="https://target.com")
    apply_profile(config, "bug_bounty")
"""

import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)


# ============================================================================
# Profile Definitions
# ============================================================================

PROFILES: Dict[str, Dict[str, Any]] = {
    "quick": {
        "description": "Fast reconnaissance scan — finds low-hanging fruit in under 2 minutes",
        "concurrency": 30,
        "timeout": 15.0,
        "max_retries": 1,
        "requests_per_second": 20.0,
        "enable_evasion": False,
        "adaptive_mode": False,
        "evasion_level": 0,
        "enable_crawl": True,
        "crawl_depth": 1,
        "crawl_max_urls": 50,
        "enable_sqli": True,
        "enable_xss": True,
        "enable_rce": True,
        "enable_lfi": True,
        "enable_ssrf": False,
        "enable_idor": False,
        "enable_jwt": False,
        "enable_csrf": False,
        "scan_timeout": 120.0,
    },

    "standard": {
        "description": "Balanced scan — good coverage with reasonable speed",
        "concurrency": 20,
        "timeout": 30.0,
        "max_retries": 3,
        "requests_per_second": 10.0,
        "enable_evasion": True,
        "adaptive_mode": False,
        "evasion_level": 2,
        "enable_crawl": True,
        "crawl_depth": 3,
        "crawl_max_urls": 300,
        "enable_sqli": True,
        "enable_xss": True,
        "enable_rce": True,
        "enable_lfi": True,
        "enable_ssrf": True,
        "enable_idor": True,
        "enable_jwt": True,
        "enable_csrf": True,
        "scan_timeout": 1800.0,
    },

    "deep": {
        "description": "Maximum depth scan — thorough testing of every parameter and endpoint",
        "concurrency": 10,
        "timeout": 45.0,
        "max_retries": 5,
        "requests_per_second": 5.0,
        "enable_evasion": True,
        "adaptive_mode": True,
        "evasion_level": 5,
        "enable_crawl": True,
        "crawl_depth": 5,
        "crawl_max_urls": 1000,
        "enable_sqli": True,
        "enable_xss": True,
        "enable_rce": True,
        "enable_lfi": True,
        "enable_ssrf": True,
        "enable_idor": True,
        "enable_jwt": True,
        "enable_csrf": True,
        "scan_timeout": 7200.0,
    },

    "stealth": {
        "description": "Low-and-slow — evade WAFs, IDS/IPS, and rate limiters",
        "concurrency": 3,
        "timeout": 60.0,
        "max_retries": 2,
        "requests_per_second": 1.0,
        "rate_limit_jitter": 0.5,
        "enable_evasion": True,
        "adaptive_mode": True,
        "evasion_level": 8,
        "tls_fingerprint": "chrome120",
        "enable_crawl": True,
        "crawl_depth": 3,
        "crawl_max_urls": 200,
        "enable_sqli": True,
        "enable_xss": True,
        "enable_rce": True,
        "enable_lfi": True,
        "enable_ssrf": True,
        "enable_idor": False,
        "enable_jwt": True,
        "enable_csrf": False,
        "scan_timeout": 7200.0,
    },

    "bug_bounty": {
        "description": "Optimized for bug bounty — focus on high-impact vulns, respect scope",
        "concurrency": 15,
        "timeout": 30.0,
        "max_retries": 3,
        "requests_per_second": 8.0,
        "enable_evasion": True,
        "adaptive_mode": True,
        "evasion_level": 3,
        "enable_crawl": True,
        "crawl_depth": 4,
        "crawl_max_urls": 500,
        "enable_sqli": True,
        "enable_xss": True,
        "enable_rce": True,
        "enable_lfi": True,
        "enable_ssrf": True,
        "enable_idor": True,
        "enable_jwt": True,
        "enable_csrf": True,
        "scan_timeout": 3600.0,
    },

    "api": {
        "description": "API-focused scan — targets REST/GraphQL endpoints, auth bypass, injection",
        "concurrency": 15,
        "timeout": 30.0,
        "max_retries": 3,
        "requests_per_second": 10.0,
        "enable_evasion": True,
        "adaptive_mode": False,
        "evasion_level": 2,
        "enable_crawl": True,
        "crawl_depth": 2,
        "crawl_max_urls": 500,
        "enable_sqli": True,
        "enable_xss": False,
        "enable_rce": True,
        "enable_lfi": True,
        "enable_ssrf": True,
        "enable_idor": True,
        "enable_jwt": True,
        "enable_csrf": False,
        "scan_timeout": 1800.0,
    },
}


def apply_profile(config, profile_name: str) -> None:
    """
    Apply a scan profile to an existing ScannerConfig.
    
    Merges profile settings into the config without overwriting
    target_url, auth settings, or output paths.

    Args:
        config: ScannerConfig instance
        profile_name: One of: quick, standard, deep, stealth, bug_bounty, api
    """
    profile_name = profile_name.lower().replace("-", "_")
    
    if profile_name not in PROFILES:
        available = ", ".join(PROFILES.keys())
        logger.warning(f"Unknown profile '{profile_name}'. Available: {available}")
        return

    profile = PROFILES[profile_name]
    preserved = {"target_url", "auth_header", "auth_cookie", "login_url",
                 "login_data", "proxy", "output_format", "output_path",
                 "log_file", "oob_provider", "oob_domain", "verbose", "debug",
                 "enable_ai_brain", "ai_provider", "ai_api_key", "ai_model",
                 "ai_ollama_model", "user_agent", "custom_headers", "wordlist_path"}

    for key, value in profile.items():
        if key == "description":
            continue
        if key in preserved:
            continue
        if hasattr(config, key):
            setattr(config, key, value)

    logger.info(f"Applied scan profile: {profile_name} — {profile['description']}")


def get_profile_names():
    """Return list of available profile names."""
    return list(PROFILES.keys())


def get_profile_info(name: str) -> Optional[Dict[str, Any]]:
    """Get profile configuration and description."""
    return PROFILES.get(name.lower().replace("-", "_"))


__all__ = ["apply_profile", "get_profile_names", "get_profile_info", "PROFILES"]
