"""Sucuri WAF Profile"""
PROFILE = {
    "vendor": "sucuri",
    "name": "Sucuri",
    "description": "Cloud-based blacklist WAF",
    "primary_techniques": ["html_entity_hex", "random_case", "space_to_tab"],
    "secondary_techniques": ["url_encode", "alternate_case"],
    "chains": [["html_entity_hex", "random_case"]],
    "weaknesses": ["Blacklist-based (known patterns)", "Case variations effective"],
    "difficulty": 4,
    "signatures": {
        "headers": ["x-sucuri-id", "x-sucuri-cache"],
        "cookies": ["sucuri_cloudproxy"],
        "body": ["sucuri", "access denied - sucuri"],
    },
}
