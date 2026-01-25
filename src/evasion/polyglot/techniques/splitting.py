"""
Keyword Splitting Techniques

Author: V-8 Security Research Team
"""

from typing import List


def concat_single_quote(payload: str) -> str:
    """Split using single quote concatenation."""
    keywords = ['SELECT', 'UNION', 'FROM', 'WHERE', 'script', 'alert']
    result = payload
    for kw in keywords:
        if kw.lower() in result.lower():
            idx = result.lower().find(kw.lower())
            original = result[idx:idx+len(kw)]
            mid = len(original) // 2
            replacement = original[:mid] + "'+'" + original[mid:]
            result = result[:idx] + replacement + result[idx+len(kw):]
            break
    return result


def concat_double_quote(payload: str) -> str:
    """Split using double quote concatenation."""
    keywords = ['SELECT', 'UNION', 'FROM', 'WHERE']
    result = payload
    for kw in keywords:
        if kw.lower() in result.lower():
            idx = result.lower().find(kw.lower())
            original = result[idx:idx+len(kw)]
            mid = len(original) // 2
            replacement = original[:mid] + '"+\"' + original[mid:]
            result = result[:idx] + replacement + result[idx+len(kw):]
            break
    return result


def char_function_mysql(payload: str) -> str:
    """Convert string to CHAR() function (MySQL)."""
    # Only convert the string literals, not the whole payload
    chars = ','.join(str(ord(c)) for c in payload)
    return f"CHAR({chars})"


def concat_function_mysql(payload: str) -> str:
    """Use CONCAT function for strings."""
    if len(payload) < 4:
        return payload
    mid = len(payload) // 2
    return f"CONCAT('{payload[:mid]}','{payload[mid:]}')"


def concat_ws_mysql(payload: str) -> str:
    """Use CONCAT_WS function."""
    parts = [f"'{c}'" for c in payload]
    return f"CONCAT_WS('',{','.join(parts)})"


def hex_unhex_mysql(payload: str) -> str:
    """Use UNHEX for string building."""
    hex_str = payload.encode().hex().upper()
    return f"UNHEX('{hex_str}')"


def fromcharcode_js(payload: str) -> str:
    """Use String.fromCharCode for JavaScript."""
    codes = ','.join(str(ord(c)) for c in payload)
    return f"String.fromCharCode({codes})"


def constructor_js(payload: str) -> str:
    """Use constructor for function building."""
    return f"[].constructor.constructor('{payload}')()"


def eval_concat_js(payload: str) -> str:
    """Use eval with string concatenation."""
    if len(payload) < 4:
        return f"eval('{payload}')"
    mid = len(payload) // 2
    return f"eval('{payload[:mid]}'+'{ payload[mid:]}')"


SPLITTING_TECHNIQUES = {
    'concat_single_quote': concat_single_quote,
    'concat_double_quote': concat_double_quote,
    'char_function_mysql': char_function_mysql,
    'concat_function_mysql': concat_function_mysql,
    'concat_ws_mysql': concat_ws_mysql,
    'hex_unhex_mysql': hex_unhex_mysql,
    'fromcharcode_js': fromcharcode_js,
    'constructor_js': constructor_js,
    'eval_concat_js': eval_concat_js,
}


def apply_splitting(payload: str, technique: str) -> str:
    if technique in SPLITTING_TECHNIQUES:
        return SPLITTING_TECHNIQUES[technique](payload)
    return payload


def apply_all_splitting(payload: str) -> List[str]:
    results = [payload]
    for name, func in SPLITTING_TECHNIQUES.items():
        try:
            modified = func(payload)
            if modified != payload and modified not in results:
                results.append(modified)
        except Exception as e:  # noqa: BLE001
            pass  # Logged above or intentional skip
    return results


__all__ = ['concat_single_quote', 'concat_double_quote', 'char_function_mysql',
           'concat_function_mysql', 'concat_ws_mysql', 'hex_unhex_mysql',
           'fromcharcode_js', 'constructor_js', 'eval_concat_js',
           'SPLITTING_TECHNIQUES', 'apply_splitting', 'apply_all_splitting']
