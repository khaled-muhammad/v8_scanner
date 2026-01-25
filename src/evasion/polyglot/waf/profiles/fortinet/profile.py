"""Fortinet WAF Profile"""
PROFILE = {
    "vendor": "fortinet",
    "name": "FortiWeb/FortiGate",
    "description": "Fortinet security appliance",
    "primary_techniques": ["double_url_encode", "random_case", "null_byte_inject"],
    "secondary_techniques": ["html_entity_decimal", "space_to_newline"],
    "chains": [["double_url_encode", "random_case"]],
    "weaknesses": ["Encoding layers bypass", "Null byte truncation"],
    "difficulty": 6,
    "signatures": {"headers": ["fortiwafsid"], "cookies": ["fortiwaf"], "body": ["fortiweb", "fortigate"]},
}
