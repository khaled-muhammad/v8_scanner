"""
Encoding Techniques - URL, Unicode, HTML, Base64, Hex

7 encoding techniques for WAF bypass.

Author: V-8 Security Research Team
"""

import urllib.parse
import base64
import html
from typing import List, Callable


def url_encode(payload: str) -> str:
    """URL encode special characters."""
    return urllib.parse.quote(payload, safe='')


def url_encode_all(payload: str) -> str:
    """URL encode ALL characters."""
    return ''.join(f'%{ord(c):02X}' for c in payload)


def double_url_encode(payload: str) -> str:
    """Double URL encode (encode twice)."""
    first = urllib.parse.quote(payload, safe='')
    return urllib.parse.quote(first, safe='')


def triple_url_encode(payload: str) -> str:
    """Triple URL encode for strong WAFs."""
    first = urllib.parse.quote(payload, safe='')
    second = urllib.parse.quote(first, safe='')
    return urllib.parse.quote(second, safe='')


def unicode_escape(payload: str) -> str:
    """Convert to unicode escape sequences."""
    result = []
    for char in payload:
        if char in '<>"\'&;(){}[]|\\':
            result.append(f'\\u{ord(char):04x}')
        else:
            result.append(char)
    return ''.join(result)


def unicode_escape_all(payload: str) -> str:
    """Escape ALL characters as unicode."""
    return ''.join(f'\\u{ord(c):04x}' for c in payload)


def html_entity_decimal(payload: str) -> str:
    """Convert to HTML decimal entities."""
    result = []
    for char in payload:
        if char in '<>"\'&':
            result.append(f'&#{ord(char)};')
        else:
            result.append(char)
    return ''.join(result)


def html_entity_hex(payload: str) -> str:
    """Convert to HTML hex entities."""
    result = []
    for char in payload:
        if char in '<>"\'&':
            result.append(f'&#x{ord(char):x};')
        else:
            result.append(char)
    return ''.join(result)


def html_entity_named(payload: str) -> str:
    """Convert to HTML named entities."""
    return html.escape(payload)


def base64_encode(payload: str) -> str:
    """Base64 encode the payload."""
    return base64.b64encode(payload.encode()).decode()


def hex_encode(payload: str) -> str:
    """Convert to hex (0xNN format)."""
    return ''.join(f'0x{ord(c):02x}' for c in payload)


def hex_encode_mysql(payload: str) -> str:
    """MySQL hex format (0xNNNN...)."""
    return '0x' + payload.encode().hex()


def overlong_utf8(payload: str) -> str:
    """Overlong UTF-8 encoding bypass."""
    # Convert < to %C0%BC (overlong encoding of <)
    replacements = {
        '<': '%C0%BC',
        '>': '%C0%BE',
        '"': '%C0%A2',
        "'": '%C0%A7',
        '/': '%C0%AF',
    }
    result = payload
    for char, encoded in replacements.items():
        result = result.replace(char, encoded)
    return result


# Registry of all encoding techniques
ENCODING_TECHNIQUES = {
    'url_encode': url_encode,
    'url_encode_all': url_encode_all,
    'double_url_encode': double_url_encode,
    'triple_url_encode': triple_url_encode,
    'unicode_escape': unicode_escape,
    'unicode_escape_all': unicode_escape_all,
    'html_entity_decimal': html_entity_decimal,
    'html_entity_hex': html_entity_hex,
    'html_entity_named': html_entity_named,
    'base64_encode': base64_encode,
    'hex_encode': hex_encode,
    'hex_encode_mysql': hex_encode_mysql,
    'overlong_utf8': overlong_utf8,
}


def apply_encoding(payload: str, technique: str) -> str:
    """Apply a specific encoding technique."""
    if technique in ENCODING_TECHNIQUES:
        return ENCODING_TECHNIQUES[technique](payload)
    return payload


def apply_all_encodings(payload: str) -> List[str]:
    """Apply all encoding techniques and return list."""
    results = [payload]  # Include original
    for name, func in ENCODING_TECHNIQUES.items():
        try:
            encoded = func(payload)
            if encoded != payload:
                results.append(encoded)
        except Exception as e:  # noqa: BLE001
            pass  # Logged above or intentional skip
    return results


__all__ = [
    'url_encode', 'url_encode_all', 'double_url_encode', 'triple_url_encode',
    'unicode_escape', 'unicode_escape_all', 
    'html_entity_decimal', 'html_entity_hex', 'html_entity_named',
    'base64_encode', 'hex_encode', 'hex_encode_mysql', 'overlong_utf8',
    'ENCODING_TECHNIQUES', 'apply_encoding', 'apply_all_encodings',
]
