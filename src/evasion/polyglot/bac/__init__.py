"""BAC Module - Elite"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import PATH_TRAVERSAL, METHOD_BYPASS, HEADER_BYPASS, ROLE_MANIPULATION, ENDPOINT_DISCOVERY, get_all_payloads as get_advanced

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'PATH_TRAVERSAL', 'METHOD_BYPASS', 'HEADER_BYPASS', 'ROLE_MANIPULATION', 'ENDPOINT_DISCOVERY', 'get_all_payloads']
