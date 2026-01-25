"""
WAF Profiles Registry

Loads all 25 WAF profiles from individual folders.

Author: V-8 Security Research Team
"""

from typing import Dict, Any
import importlib
import logging

logger = logging.getLogger(__name__)

# List of all WAF profile folders
WAF_VENDORS = [
    'cloudflare', 'akamai', 'imperva', 'aws_waf', 'azure_waf',
    'modsecurity', 'sucuri', 'f5_bigip', 'fortinet', 'wordfence',
    'barracuda', 'radware', 'citrix', 'fastly', 'wallarm',
    'comodo', 'stackpath', 'reblaze', 'safedog', 'denyall',
    'edgecast', 'cloudbric', 'alibaba', 'palo_alto', 'incapsula',
]

# Registry of all profiles
WAF_PROFILES: Dict[str, Dict[str, Any]] = {}


def load_profiles():
    """Load all WAF profiles from subfolders."""
    global WAF_PROFILES
    
    for vendor in WAF_VENDORS:
        try:
            module = importlib.import_module(f'.{vendor}', package='polyglot.waf.profiles')
            if hasattr(module, 'PROFILE'):
                WAF_PROFILES[vendor] = module.PROFILE
                logger.debug(f"Loaded WAF profile: {vendor}")
        except ImportError as e:
            logger.debug(f"Could not load {vendor}: {e}")


def get_profile(vendor: str) -> Dict[str, Any]:
    """Get a specific WAF profile by vendor name."""
    if not WAF_PROFILES:
        load_profiles()
    return WAF_PROFILES.get(vendor, {})


def get_all_vendors() -> list:
    """Get list of all supported WAF vendors."""
    return WAF_VENDORS


def get_all_profiles() -> Dict[str, Dict[str, Any]]:
    """Get all loaded profiles."""
    if not WAF_PROFILES:
        load_profiles()
    return WAF_PROFILES


# Load on import
load_profiles()

__all__ = ['WAF_VENDORS', 'WAF_PROFILES', 'load_profiles', 'get_profile', 'get_all_vendors', 'get_all_profiles']
