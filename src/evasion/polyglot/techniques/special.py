"""
Special Characters & Null Byte Techniques

Author: V-8 Security Research Team
"""

import random
from typing import List


def null_byte_inject(payload: str) -> str:
    """Insert null byte in the middle."""
    if len(payload) < 3:
        return payload
    mid = len(payload) // 2
    return payload[:mid] + '%00' + payload[mid:]


def null_byte_end(payload: str) -> str:
    """Add null byte at end."""
    return payload + '%00'


def null_byte_start(payload: str) -> str:
    """Add null byte at start."""
    return '%00' + payload


def backslash_escape(payload: str) -> str:
    """Add backslash escapes."""
    return payload.replace("'", "\\'").replace('"', '\\"')


def double_quote_escape(payload: str) -> str:
    """Double the quotes."""
    return payload.replace("'", "''").replace('"', '""')


def remove_quotes(payload: str) -> str:
    """Remove quotes (rely on numeric context)."""
    return payload.replace("'", "").replace('"', '')


def backtick_instead(payload: str) -> str:
    """Use backticks instead of quotes (MySQL)."""
    return payload.replace("'", '`').replace('"', '`')


def unicode_quotes(payload: str) -> str:
    """Use unicode quote characters."""
    return payload.replace("'", '\u2019').replace('"', '\u201d')


def truncation_bypass(payload: str) -> str:
    """Add long string to trigger truncation."""
    return payload + 'A' * 100


def backspace_inject(payload: str) -> str:
    """Inject backspace characters."""
    return payload.replace(' ', ' %08')


def bell_char_inject(payload: str) -> str:
    """Inject bell character."""
    return payload.replace(' ', ' %07')


SPECIAL_TECHNIQUES = {
    'null_byte_inject': null_byte_inject,
    'null_byte_end': null_byte_end,
    'null_byte_start': null_byte_start,
    'backslash_escape': backslash_escape,
    'double_quote_escape': double_quote_escape,
    'remove_quotes': remove_quotes,
    'backtick_instead': backtick_instead,
    'unicode_quotes': unicode_quotes,
    'truncation_bypass': truncation_bypass,
    'backspace_inject': backspace_inject,
    'bell_char_inject': bell_char_inject,
}


def apply_special(payload: str, technique: str) -> str:
    if technique in SPECIAL_TECHNIQUES:
        return SPECIAL_TECHNIQUES[technique](payload)
    return payload


def apply_all_special(payload: str) -> List[str]:
    results = [payload]
    for name, func in SPECIAL_TECHNIQUES.items():
        try:
            modified = func(payload)
            if modified != payload and modified not in results:
                results.append(modified)
        except Exception as e:  # noqa: BLE001
            pass  # Logged above or intentional skip
    return results


__all__ = ['null_byte_inject', 'null_byte_end', 'null_byte_start',
           'backslash_escape', 'double_quote_escape', 'remove_quotes',
           'backtick_instead', 'unicode_quotes', 'truncation_bypass',
           'backspace_inject', 'bell_char_inject',
           'SPECIAL_TECHNIQUES', 'apply_special', 'apply_all_special']
