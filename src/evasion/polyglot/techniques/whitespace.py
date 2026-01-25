"""
Whitespace Manipulation Techniques

Author: V-8 Security Research Team
"""

import random
from typing import List


def space_to_tab(payload: str) -> str:
    """Replace spaces with tabs."""
    return payload.replace(' ', '\t')


def space_to_newline(payload: str) -> str:
    """Replace spaces with newlines."""
    return payload.replace(' ', '\n')


def space_to_carriage(payload: str) -> str:
    """Replace spaces with carriage return."""
    return payload.replace(' ', '\r')


def space_to_multiple(payload: str) -> str:
    """Replace single space with multiple spaces."""
    return payload.replace(' ', '   ')


def space_to_encoded_tab(payload: str) -> str:
    """Replace spaces with URL-encoded tab."""
    return payload.replace(' ', '%09')


def space_to_encoded_newline(payload: str) -> str:
    """Replace spaces with URL-encoded newline."""
    return payload.replace(' ', '%0a')


def space_to_plus(payload: str) -> str:
    """Replace spaces with + (URL standard)."""
    return payload.replace(' ', '+')


def space_to_comment(payload: str) -> str:
    """Replace spaces with SQL comments /**/ ."""
    return payload.replace(' ', '/**/')


def space_to_mysql_comment(payload: str) -> str:
    """Replace spaces with MySQL version comments."""
    return payload.replace(' ', '/*!*/')


def space_to_mixed(payload: str) -> str:
    """Replace spaces with random whitespace alternatives."""
    alternatives = ['\t', '\n', '/**/', '%09', '%0a', '  ']
    result = []
    for char in payload:
        if char == ' ':
            result.append(random.choice(alternatives))
        else:
            result.append(char)
    return ''.join(result)


def remove_spaces(payload: str) -> str:
    """Remove all spaces (where syntax allows)."""
    return payload.replace(' ', '')


WHITESPACE_TECHNIQUES = {
    'space_to_tab': space_to_tab,
    'space_to_newline': space_to_newline,
    'space_to_carriage': space_to_carriage,
    'space_to_multiple': space_to_multiple,
    'space_to_encoded_tab': space_to_encoded_tab,
    'space_to_encoded_newline': space_to_encoded_newline,
    'space_to_plus': space_to_plus,
    'space_to_comment': space_to_comment,
    'space_to_mysql_comment': space_to_mysql_comment,
    'space_to_mixed': space_to_mixed,
    'remove_spaces': remove_spaces,
}


def apply_whitespace(payload: str, technique: str) -> str:
    if technique in WHITESPACE_TECHNIQUES:
        return WHITESPACE_TECHNIQUES[technique](payload)
    return payload


def apply_all_whitespace(payload: str) -> List[str]:
    results = [payload]
    for name, func in WHITESPACE_TECHNIQUES.items():
        try:
            modified = func(payload)
            if modified != payload and modified not in results:
                results.append(modified)
        except Exception as e:  # noqa: BLE001
            pass  # Logged above or intentional skip
    return results


__all__ = ['space_to_tab', 'space_to_newline', 'space_to_carriage', 
           'space_to_multiple', 'space_to_encoded_tab', 'space_to_encoded_newline',
           'space_to_plus', 'space_to_comment', 'space_to_mysql_comment',
           'space_to_mixed', 'remove_spaces',
           'WHITESPACE_TECHNIQUES', 'apply_whitespace', 'apply_all_whitespace']
