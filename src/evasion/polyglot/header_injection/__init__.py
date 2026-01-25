"""Header Injection Module - Elite"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import CRLF, RESPONSE_SPLITTING, HOST_HEADER, CACHE_POISONING, REQUEST_SMUGGLING, get_all_payloads as get_advanced

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'CRLF', 'RESPONSE_SPLITTING', 'HOST_HEADER', 'CACHE_POISONING', 'REQUEST_SMUGGLING', 'get_all_payloads']
