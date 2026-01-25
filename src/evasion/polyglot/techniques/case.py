"""
Case Manipulation Techniques

Author: V-8 Security Research Team
"""

import random
from typing import List


def random_case(payload: str) -> str:
    """Randomly swap case of each character."""
    return ''.join(c.upper() if random.random() > 0.5 else c.lower() for c in payload)


def alternate_case(payload: str) -> str:
    """Alternate upper/lower case (aLtErNaTe)."""
    result = []
    upper = False
    for c in payload:
        if c.isalpha():
            result.append(c.upper() if upper else c.lower())
            upper = not upper
        else:
            result.append(c)
    return ''.join(result)


def inverse_case(payload: str) -> str:
    """Inverse the case of each character."""
    return payload.swapcase()


def capitalize_words(payload: str) -> str:
    """Capitalize first letter of each word."""
    return payload.title()


def first_upper(payload: str) -> str:
    """Only first character uppercase."""
    if payload:
        return payload[0].upper() + payload[1:].lower()
    return payload


def keywords_upper(payload: str) -> str:
    """Make SQL/JS keywords uppercase, rest lowercase."""
    keywords = ['SELECT', 'UNION', 'FROM', 'WHERE', 'AND', 'OR', 'INSERT', 
                'UPDATE', 'DELETE', 'DROP', 'SCRIPT', 'ALERT', 'ONERROR', 
                'ONLOAD', 'EVAL', 'FUNCTION']
    result = payload.lower()
    for kw in keywords:
        import re
        result = re.sub(rf'\b{kw.lower()}\b', kw, result, flags=re.IGNORECASE)
    return result


def keywords_mixed_case(payload: str) -> str:
    """Make SQL/JS keywords mixed case."""
    keywords = ['select', 'union', 'from', 'where', 'script', 'alert']
    result = payload
    for kw in keywords:
        import re
        mixed = ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(kw))
        result = re.sub(rf'\b{kw}\b', mixed, result, flags=re.IGNORECASE)
    return result


CASE_TECHNIQUES = {
    'random_case': random_case,
    'alternate_case': alternate_case,
    'inverse_case': inverse_case,
    'capitalize_words': capitalize_words,
    'first_upper': first_upper,
    'keywords_upper': keywords_upper,
    'keywords_mixed_case': keywords_mixed_case,
}


def apply_case(payload: str, technique: str) -> str:
    if technique in CASE_TECHNIQUES:
        return CASE_TECHNIQUES[technique](payload)
    return payload


def apply_all_case(payload: str) -> List[str]:
    results = [payload]
    for name, func in CASE_TECHNIQUES.items():
        try:
            modified = func(payload)
            if modified != payload and modified not in results:
                results.append(modified)
        except Exception as e:  # noqa: BLE001
            pass  # Logged above or intentional skip
    return results


__all__ = ['random_case', 'alternate_case', 'inverse_case', 'capitalize_words',
           'first_upper', 'keywords_upper', 'keywords_mixed_case',
           'CASE_TECHNIQUES', 'apply_case', 'apply_all_case']
