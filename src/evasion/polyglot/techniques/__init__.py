"""
Techniques Module - 60+ Mutation Techniques

Categories:
- encoding: 13 techniques
- case: 7 techniques
- whitespace: 11 techniques
- comments: 9 techniques
- special: 11 techniques
- splitting: 9 techniques
+ chaining support

Author: V-8 Security Research Team
"""

from .encoding import (
    ENCODING_TECHNIQUES, apply_encoding, apply_all_encodings,
    url_encode, double_url_encode, triple_url_encode,
    unicode_escape, html_entity_decimal, html_entity_hex,
    base64_encode, hex_encode, overlong_utf8,
)

from .case import (
    CASE_TECHNIQUES, apply_case, apply_all_case,
    random_case, alternate_case, inverse_case,
)

from .whitespace import (
    WHITESPACE_TECHNIQUES, apply_whitespace, apply_all_whitespace,
    space_to_tab, space_to_comment, space_to_mixed,
)

from .comments import (
    COMMENT_TECHNIQUES, apply_comment, apply_all_comments,
    sql_inline_comment, mysql_version_comment, html_comment_inject,
)

from .special import (
    SPECIAL_TECHNIQUES, apply_special, apply_all_special,
    null_byte_inject, null_byte_end, backslash_escape,
)

from .splitting import (
    SPLITTING_TECHNIQUES, apply_splitting, apply_all_splitting,
    char_function_mysql, fromcharcode_js, constructor_js,
)

from .chainer import (
    ALL_TECHNIQUES, WAF_CHAINS, TechniqueChainer, get_chainer,
)


# Count total techniques
TECHNIQUE_COUNT = (
    len(ENCODING_TECHNIQUES) + len(CASE_TECHNIQUES) + 
    len(WHITESPACE_TECHNIQUES) + len(COMMENT_TECHNIQUES) + 
    len(SPECIAL_TECHNIQUES) + len(SPLITTING_TECHNIQUES)
)


__all__ = [
    # Technique registries
    'ENCODING_TECHNIQUES', 'CASE_TECHNIQUES', 'WHITESPACE_TECHNIQUES',
    'COMMENT_TECHNIQUES', 'SPECIAL_TECHNIQUES', 'SPLITTING_TECHNIQUES',
    'ALL_TECHNIQUES', 'WAF_CHAINS',
    
    # Apply functions
    'apply_encoding', 'apply_all_encodings',
    'apply_case', 'apply_all_case',
    'apply_whitespace', 'apply_all_whitespace',
    'apply_comment', 'apply_all_comments',
    'apply_special', 'apply_all_special',
    'apply_splitting', 'apply_all_splitting',
    
    # Chainer
    'TechniqueChainer', 'get_chainer',
    
    # Individual techniques (commonly used)
    'url_encode', 'double_url_encode', 'triple_url_encode',
    'unicode_escape', 'html_entity_hex', 'base64_encode',
    'random_case', 'alternate_case',
    'space_to_comment', 'sql_inline_comment', 'mysql_version_comment',
    'null_byte_inject', 'char_function_mysql',
    
    # Stats
    'TECHNIQUE_COUNT',
]
