"""Cloudflare WAF Profile"""
from dataclasses import dataclass
from typing import List

PROFILE = {
    "vendor": "cloudflare",
    "name": "Cloudflare",
    "description": "ML-based + signature detection, very common",
    "primary_techniques": [
        "unicode_escape",
        "double_url_encode",
        "random_case",
    ],
    "secondary_techniques": [
        "html_entity_hex",
        "mysql_version_comment",
        "space_to_comment",
    ],
    "chains": [
        ["unicode_escape", "random_case"],
        ["double_url_encode", "space_to_comment"],
        ["html_entity_hex", "mysql_version_comment"],
    ],
    "weaknesses": [
        "Unicode normalization bypass",
        "Case variation in SQL keywords",
        "Double URL encoding",
    ],
    "difficulty": 7,
    "signatures": {
        "headers": ["cf-ray", "cf-request-id", "cf-cache-status"],
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
        "body": ["cloudflare", "attention required", "ray id:"],
    },
}
