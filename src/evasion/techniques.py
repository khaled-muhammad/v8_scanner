"""
Advanced Evasion Techniques Library.

40+ mutation techniques for WAF bypass.
Organized by category for intelligent selection.

Author: V-8 Security Research Team
"""

from enum import Enum
from typing import Dict, List, Callable
import secrets
import urllib.parse
import html
import re


class TechniqueCategory(Enum):
    """Categories of evasion techniques."""
    ENCODING = "encoding"
    CASE = "case"
    WHITESPACE = "whitespace"
    COMMENT = "comment"
    CONCATENATION = "concatenation"
    UNICODE = "unicode"
    NULL_BYTE = "null_byte"
    DOUBLE_ENCODING = "double_encoding"
    KEYWORD_SPLITTING = "keyword_splitting"
    SEMANTIC = "semantic"
    PROTOCOL = "protocol"
    STRUCTURAL = "structural"


# =============================================================================
# ENCODING TECHNIQUES (8)
# =============================================================================

def url_encode(payload: str) -> str:
    """Standard URL encoding."""
    return urllib.parse.quote(payload, safe='')


def url_encode_all(payload: str) -> str:
    """URL encode every character."""
    return ''.join(f'%{ord(c):02X}' for c in payload)


def double_url_encode(payload: str) -> str:
    """Double URL encoding."""
    return urllib.parse.quote(urllib.parse.quote(payload, safe=''), safe='')


def triple_url_encode(payload: str) -> str:
    """Triple URL encoding."""
    return urllib.parse.quote(urllib.parse.quote(urllib.parse.quote(payload, safe=''), safe=''), safe='')


def html_entity_encode(payload: str) -> str:
    """HTML entity encoding."""
    return html.escape(payload)


def html_entity_decimal(payload: str) -> str:
    """HTML decimal entity encoding."""
    return ''.join(f'&#{ord(c)};' for c in payload)


def html_entity_hex(payload: str) -> str:
    """HTML hex entity encoding."""
    return ''.join(f'&#x{ord(c):x};' for c in payload)


def base64_encode(payload: str) -> str:
    """Base64 encoding (returns wrapper for JavaScript)."""
    import base64
    encoded = base64.b64encode(payload.encode()).decode()
    return f"eval(atob('{encoded}'))"


# =============================================================================
# CASE TECHNIQUES (5)
# =============================================================================

def random_case(payload: str) -> str:
    """Random case mixing."""
    return ''.join(
        c.upper() if secrets.randbelow(2) else c.lower()
        for c in payload
    )


def alternating_case(payload: str) -> str:
    """Alternating case."""
    return ''.join(
        c.upper() if i % 2 else c.lower()
        for i, c in enumerate(payload)
    )


def uppercase(payload: str) -> str:
    """All uppercase."""
    return payload.upper()


def lowercase(payload: str) -> str:
    """All lowercase."""
    return payload.lower()


def capitalize_keywords(payload: str) -> str:
    """Capitalize SQL keywords."""
    keywords = ['SELECT', 'UNION', 'WHERE', 'FROM', 'AND', 'OR', 'INSERT', 'UPDATE', 'DELETE']
    result = payload
    for kw in keywords:
        result = re.sub(rf'\b{kw}\b', kw, result, flags=re.IGNORECASE)
    return result


# =============================================================================
# WHITESPACE TECHNIQUES (6)
# =============================================================================

def tab_replace(payload: str) -> str:
    """Replace spaces with tabs."""
    return payload.replace(' ', '\t')


def newline_replace(payload: str) -> str:
    """Replace spaces with newlines."""
    return payload.replace(' ', '\n')


def carriage_return_replace(payload: str) -> str:
    """Replace spaces with carriage returns."""
    return payload.replace(' ', '\r')


def mixed_whitespace(payload: str) -> str:
    """Mix different whitespace characters."""
    whitespace = [' ', '\t', '\n', '\r', '\x0b', '\x0c']
    result = list(payload)
    for i, c in enumerate(result):
        if c == ' ':
            result[i] = secrets.choice(whitespace)
    return ''.join(result)


def multi_space(payload: str) -> str:
    """Multiple spaces."""
    return payload.replace(' ', '  ')


def no_space(payload: str) -> str:
    """Remove spaces where possible."""
    # For SQL: OR 1=1 becomes OR/**/1=1
    return payload.replace(' ', '/**/')


# =============================================================================
# COMMENT TECHNIQUES (6)
# =============================================================================

def inline_comment_sql(payload: str) -> str:
    """SQL inline comments between keywords."""
    return payload.replace(' ', '/**/')


def mysql_version_comment(payload: str) -> str:
    """MySQL version-specific comments."""
    # /*!50000 ... */ executes on MySQL 5.0+
    keywords = ['SELECT', 'UNION', 'WHERE', 'OR', 'AND']
    result = payload
    for kw in keywords:
        result = re.sub(rf'\b({kw})\b', rf'/*!50000\1*/', result, flags=re.IGNORECASE)
    return result


def nested_comment(payload: str) -> str:
    """Nested comments."""
    return f"/*{payload}*/"


def html_comment_wrap(payload: str) -> str:
    """HTML comment wrapping."""
    return f"<!--{payload}-->"


def js_comment_wrap(payload: str) -> str:
    """JavaScript comment bypass."""
    return f"//{payload}\n"


def multiline_comment_break(payload: str) -> str:
    """Break payload with multiline comments."""
    return '/**/'.join(list(payload))


# =============================================================================
# CONCATENATION TECHNIQUES (5)
# =============================================================================

def string_concat_sql(payload: str) -> str:
    """SQL string concatenation."""
    parts = [payload[i:i+2] for i in range(0, len(payload), 2)]
    return "CONCAT(" + ",".join(f"'{p}'" for p in parts) + ")"


def string_concat_js(payload: str) -> str:
    """JavaScript string concatenation."""
    parts = [payload[i:i+2] for i in range(0, len(payload), 2)]
    return "+".join(f"'{p}'" for p in parts)


def char_code_concat(payload: str) -> str:
    """String.fromCharCode concatenation."""
    codes = [str(ord(c)) for c in payload]
    return f"String.fromCharCode({','.join(codes)})"


def array_join(payload: str) -> str:
    """Array join concatenation."""
    parts = list(payload)
    joined = "','".join(parts)
    return f"['{joined}'].join('')"


def split_keyword(payload: str) -> str:
    """Split keywords with concatenation."""
    # SELECT becomes SE'+'LECT (JavaScript style)
    return "'+'" .join([payload[i:i+2] for i in range(0, len(payload), 2)])


# =============================================================================
# UNICODE TECHNIQUES (5)
# =============================================================================

def unicode_escape_js(payload: str) -> str:
    """JavaScript unicode escape."""
    return ''.join(f'\\u{ord(c):04x}' for c in payload)


def unicode_escape_percent(payload: str) -> str:
    """Percent unicode escape."""
    return ''.join(f'%u{ord(c):04x}' for c in payload)


def utf8_overlong(payload: str) -> str:
    """UTF-8 overlong encoding (2-byte for ASCII)."""
    result = []
    for c in payload:
        o = ord(c)
        if o < 128:
            # Overlong 2-byte encoding
            result.append(f'%{0xC0 | (o >> 6):02X}%{0x80 | (o & 0x3F):02X}')
        else:
            result.append(c)
    return ''.join(result)


def fullwidth_unicode(payload: str) -> str:
    """Fullwidth unicode characters."""
    result = []
    for c in payload:
        o = ord(c)
        if 0x21 <= o <= 0x7E:
            # Fullwidth range
            result.append(chr(o + 0xFEE0))
        else:
            result.append(c)
    return ''.join(result)


def homoglyph_replace(payload: str) -> str:
    """Replace characters with lookalikes."""
    homoglyphs = {
        'a': 'а', 'e': 'е', 'o': 'о', 'p': 'р',  # Cyrillic
        'c': 'с', 'x': 'х', 'y': 'у',
    }
    return ''.join(homoglyphs.get(c.lower(), c) for c in payload)


# =============================================================================
# NULL BYTE TECHNIQUES (3)
# =============================================================================

def null_byte_prefix(payload: str) -> str:
    """Null byte at start."""
    return f'%00{payload}'


def null_byte_middle(payload: str) -> str:
    """Null bytes between characters."""
    return '%00'.join(list(payload))


def null_byte_suffix(payload: str) -> str:
    """Null byte at end."""
    return f'{payload}%00'


# =============================================================================
# STRUCTURAL TECHNIQUES (5)
# =============================================================================

def reverse_payload(payload: str) -> str:
    """Reverse and use JavaScript to reverse back."""
    return f"[...'{payload[::-1]}'].reverse().join('')"


def chunk_payload(payload: str, size: int = 3) -> str:
    """Chunk into parts."""
    return '_'.join(payload[i:i+size] for i in range(0, len(payload), size))


def repeat_padding(payload: str) -> str:
    """Add repeating padding."""
    padding = secrets.choice(['X', 'A', '0']) * secrets.randbelow(5)
    return f'{padding}{payload}{padding}'


def boundary_wrap(payload: str) -> str:
    """Wrap with boundary markers."""
    boundary = secrets.token_hex(4)
    return f'--{boundary}--{payload}--{boundary}--'


def nested_payload(payload: str) -> str:
    """Nest payload inside itself."""
    return payload.replace('alert', 'alealertrt')


# =============================================================================
# TECHNIQUE REGISTRY
# =============================================================================

ALL_TECHNIQUES: Dict[str, Callable[[str], str]] = {
    # Encoding (8)
    'url_encode': url_encode,
    'url_encode_all': url_encode_all,
    'double_url_encode': double_url_encode,
    'triple_url_encode': triple_url_encode,
    'html_entity_encode': html_entity_encode,
    'html_entity_decimal': html_entity_decimal,
    'html_entity_hex': html_entity_hex,
    'base64_encode': base64_encode,
    
    # Case (5)
    'random_case': random_case,
    'alternating_case': alternating_case,
    'uppercase': uppercase,
    'lowercase': lowercase,
    'capitalize_keywords': capitalize_keywords,
    
    # Whitespace (6)
    'tab_replace': tab_replace,
    'newline_replace': newline_replace,
    'carriage_return_replace': carriage_return_replace,
    'mixed_whitespace': mixed_whitespace,
    'multi_space': multi_space,
    'no_space': no_space,
    
    # Comment (6)
    'inline_comment_sql': inline_comment_sql,
    'mysql_version_comment': mysql_version_comment,
    'nested_comment': nested_comment,
    'html_comment_wrap': html_comment_wrap,
    'js_comment_wrap': js_comment_wrap,
    'multiline_comment_break': multiline_comment_break,
    
    # Concatenation (5)
    'string_concat_sql': string_concat_sql,
    'string_concat_js': string_concat_js,
    'char_code_concat': char_code_concat,
    'array_join': array_join,
    'split_keyword': split_keyword,
    
    # Unicode (5)
    'unicode_escape_js': unicode_escape_js,
    'unicode_escape_percent': unicode_escape_percent,
    'utf8_overlong': utf8_overlong,
    'fullwidth_unicode': fullwidth_unicode,
    'homoglyph_replace': homoglyph_replace,
    
    # Null byte (3)
    'null_byte_prefix': null_byte_prefix,
    'null_byte_middle': null_byte_middle,
    'null_byte_suffix': null_byte_suffix,
    
    # Structural (5)
    'reverse_payload': reverse_payload,
    'chunk_payload': chunk_payload,
    'repeat_padding': repeat_padding,
    'boundary_wrap': boundary_wrap,
    'nested_payload': nested_payload,
}


def get_technique(name: str) -> Callable[[str], str]:
    """Get technique function by name."""
    return ALL_TECHNIQUES.get(name)


def get_all_technique_names() -> List[str]:
    """Get all technique names."""
    return list(ALL_TECHNIQUES.keys())


def get_technique_count() -> int:
    """Get total number of techniques."""
    return len(ALL_TECHNIQUES)


def apply_technique(payload: str, technique_name: str) -> str:
    """Apply a technique to a payload."""
    func = get_technique(technique_name)
    if func:
        return func(payload)
    return payload


def apply_chain(payload: str, techniques: List[str]) -> str:
    """Apply multiple techniques in sequence."""
    result = payload
    for tech in techniques:
        result = apply_technique(result, tech)
    return result


__version__ = '3.0.0'
__all__ = [
    'TechniqueCategory',
    'ALL_TECHNIQUES',
    'get_technique',
    'get_all_technique_names',
    'get_technique_count',
    'apply_technique',
    'apply_chain',
]
