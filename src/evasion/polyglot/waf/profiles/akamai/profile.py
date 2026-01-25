"""Akamai WAF Profile"""
PROFILE = {
    "vendor": "akamai",
    "name": "Akamai",
    "description": "Enterprise WAF with strong regex",
    "primary_techniques": ["triple_url_encode", "null_byte_inject", "overlong_utf8"],
    "secondary_techniques": ["space_to_tab", "alternate_case", "concat_single_quote"],
    "chains": [["triple_url_encode", "null_byte_inject"], ["overlong_utf8", "space_to_tab"]],
    "weaknesses": ["Triple encoding slips through", "Null bytes confuse parser", "Overlong UTF-8 sequences"],
    "difficulty": 8,
    "signatures": {
        "headers": ["akamai", "akamaighost", "x-akamai-transformed"],
        "cookies": ["akavpau", "akacd", "aka_a2"],
        "body": ["akamaighost", "reference #"],
    },
}
