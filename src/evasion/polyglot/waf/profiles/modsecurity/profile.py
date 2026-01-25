"""ModSecurity WAF Profile"""
PROFILE = {
    "vendor": "modsecurity",
    "name": "ModSecurity",
    "description": "Open source WAF with CRS rules",
    "primary_techniques": ["sql_inline_comment", "unicode_escape", "space_to_comment"],
    "secondary_techniques": ["html_entity_hex", "null_byte_end", "mysql_version_comment"],
    "chains": [["sql_inline_comment", "space_to_comment"], ["unicode_escape", "null_byte_end"], ["html_entity_hex", "mysql_version_comment"]],
    "weaknesses": ["CRS rules are public/known", "Paranoia level dependent", "Comment injection effective"],
    "difficulty": 6,
    "signatures": {
        "headers": ["mod_security", "modsecurity"],
        "cookies": [],
        "body": ["modsecurity", "owasp", "not acceptable", "noyb"],
    },
}
