"""Imperva/Incapsula WAF Profile"""
PROFILE = {
    "vendor": "imperva",
    "name": "Imperva/Incapsula",
    "description": "Signature-based with whitelist approach",
    "primary_techniques": ["double_url_encode", "sql_inline_comment", "random_case"],
    "secondary_techniques": ["unicode_escape", "space_to_newline", "dash_comment_end"],
    "chains": [["double_url_encode", "sql_inline_comment"], ["random_case", "space_to_newline"]],
    "weaknesses": ["Comment injection inside keywords", "Case variation bypasses signatures"],
    "difficulty": 7,
    "signatures": {
        "headers": ["x-iinfo", "x-cdn"],
        "cookies": ["incap_ses", "visid_incap", "nlbi_"],
        "body": ["incapsula", "incident id", "powered by incapsula"],
    },
}
