"""IDOR Module - Elite"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import NUMERIC, UUID, ENCODED, PARAMETER_POLLUTION, OBJECT_MANIPULATION, get_all_payloads as get_advanced

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'NUMERIC', 'UUID', 'ENCODED', 'PARAMETER_POLLUTION', 'OBJECT_MANIPULATION', 'get_all_payloads']
