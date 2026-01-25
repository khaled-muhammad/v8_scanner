"""CSRF Module - Elite"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import TOKEN_BYPASS, TOKEN_MANIPULATION, HEADER_BYPASS, METHOD_OVERRIDE, CONTENT_TYPE_BYPASS, get_all_payloads as get_advanced

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'TOKEN_BYPASS', 'TOKEN_MANIPULATION', 'HEADER_BYPASS', 'METHOD_OVERRIDE', 'CONTENT_TYPE_BYPASS', 'get_all_payloads']
