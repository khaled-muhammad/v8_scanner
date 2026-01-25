"""LFI Module - Elite Arsenal"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import LINUX_FILES, WINDOWS_FILES, ENCODING_BYPASS, PHP_WRAPPERS, LOG_POISONING, get_all_payloads as get_advanced, get_by_target

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'LINUX_FILES', 'WINDOWS_FILES', 'ENCODING_BYPASS', 'PHP_WRAPPERS', 'LOG_POISONING', 'get_all_payloads', 'get_by_target']
