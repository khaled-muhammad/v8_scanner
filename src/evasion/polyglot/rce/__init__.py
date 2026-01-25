"""RCE Module - Elite Arsenal"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import (
    LINUX_BASIC, LINUX_ADVANCED, LINUX_OBFUSCATED,
    WINDOWS_BASIC, WINDOWS_ADVANCED, WINDOWS_OBFUSCATED,
    SSTI_PAYLOADS, get_all_payloads as get_advanced, get_by_os,
)

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = [
    'PAYLOADS', 'get_category', 'LINUX_BASIC', 'LINUX_ADVANCED', 'LINUX_OBFUSCATED',
    'WINDOWS_BASIC', 'WINDOWS_ADVANCED', 'WINDOWS_OBFUSCATED', 'SSTI_PAYLOADS',
    'get_all_payloads', 'get_by_os',
]
