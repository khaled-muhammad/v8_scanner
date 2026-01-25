"""F5 BIG-IP WAF Profile"""
PROFILE = {
    "vendor": "f5_bigip",
    "name": "F5 BIG-IP ASM",
    "description": "Enterprise-grade with ASM signatures",
    "primary_techniques": ["triple_url_encode", "unicode_escape", "sql_inline_comment"],
    "secondary_techniques": ["concat_single_quote", "char_function_mysql", "space_to_mysql_comment"],
    "chains": [["triple_url_encode", "sql_inline_comment"], ["unicode_escape", "char_function_mysql"]],
    "weaknesses": ["Complex encoding bypass", "Comment-based evasion"],
    "difficulty": 8,
    "signatures": {
        "headers": ["x-wa-info", "bigip"],
        "cookies": ["bigipserver", "ts", "f5_cspm"],
        "body": ["bigip", "f5 networks", "the requested url was rejected"],
    },
}
