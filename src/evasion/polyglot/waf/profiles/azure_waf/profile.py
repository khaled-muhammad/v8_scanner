"""Azure WAF Profile"""
PROFILE = {
    "vendor": "azure_waf",
    "name": "Azure WAF",
    "description": "Microsoft Azure WAF service",
    "primary_techniques": ["unicode_escape", "random_case", "html_entity_decimal"],
    "secondary_techniques": ["double_url_encode", "space_to_encoded_tab"],
    "chains": [["unicode_escape", "random_case"], ["html_entity_decimal", "space_to_encoded_tab"]],
    "weaknesses": ["Unicode handling gaps", "Entity encoding bypass"],
    "difficulty": 6,
    "signatures": {
        "headers": ["x-azure-ref", "x-ms-routing-name", "x-fd-healthprobe"],
        "cookies": ["ardaffinity"],
        "body": ["azure", "microsoft"],
    },
}
