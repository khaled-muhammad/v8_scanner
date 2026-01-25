"""XSS Module - Elite Arsenal"""
from .payloads import PAYLOADS, get_all_payloads as get_base_payloads, get_category
from .advanced import (
    REFLECTED_PAYLOADS, DOM_PAYLOADS, JAVASCRIPT_URI_PAYLOADS,
    DATA_URI_PAYLOADS, WAF_BYPASS_PAYLOADS, POLYGLOT_PAYLOADS,
    STORED_PAYLOADS, get_all_payloads as get_advanced_payloads, get_by_context,
)

def get_all_payloads() -> list:
    payloads = set()
    payloads.update(get_base_payloads())
    payloads.update(get_advanced_payloads())
    return list(payloads)

__all__ = [
    'PAYLOADS', 'get_category',
    'REFLECTED_PAYLOADS', 'DOM_PAYLOADS', 'JAVASCRIPT_URI_PAYLOADS',
    'DATA_URI_PAYLOADS', 'WAF_BYPASS_PAYLOADS', 'POLYGLOT_PAYLOADS',
    'STORED_PAYLOADS', 'get_all_payloads', 'get_by_context',
]
