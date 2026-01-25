"""JWT Module - Elite"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import ALG_NONE, ALG_CONFUSION, SIGNATURE_BYPASS, CLAIM_INJECTION, KID_INJECTION, JKU_X5U_INJECTION, get_all_payloads as get_advanced

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'ALG_NONE', 'ALG_CONFUSION', 'SIGNATURE_BYPASS', 'CLAIM_INJECTION', 'KID_INJECTION', 'JKU_X5U_INJECTION', 'get_all_payloads']
