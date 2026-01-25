"""
WAF Bypass Strategies - Techniques for each WAF

Maps WAF vendors to their effective bypass techniques.

Author: V-8 Security Research Team
"""

from typing import Dict, List, Optional
from dataclasses import dataclass
from .fingerprint import WAFVendor


@dataclass
class WAFBypassProfile:
    """Bypass profile for a specific WAF."""
    vendor: WAFVendor
    name: str
    description: str
    
    # Primary techniques (try first)
    primary_techniques: List[str]
    
    # Secondary techniques (fallback)
    secondary_techniques: List[str]
    
    # Technique chains (apply in sequence)
    chains: List[List[str]]
    
    # Known weaknesses
    weaknesses: List[str]
    
    # Detection difficulty (1-10)
    difficulty: int = 5


# WAF Bypass Profiles Database
WAF_PROFILES: Dict[WAFVendor, WAFBypassProfile] = {
    
    WAFVendor.CLOUDFLARE: WAFBypassProfile(
        vendor=WAFVendor.CLOUDFLARE,
        name="Cloudflare",
        description="ML-based + signature detection, very common",
        primary_techniques=[
            "unicode_escape",
            "double_url_encode",
            "random_case",
        ],
        secondary_techniques=[
            "html_entity_hex",
            "mysql_version_comment",
            "space_to_comment",
        ],
        chains=[
            ["unicode_escape", "random_case"],
            ["double_url_encode", "space_to_comment"],
            ["html_entity_hex", "mysql_version_comment"],
        ],
        weaknesses=[
            "Unicode normalization bypass",
            "Case variation in SQL keywords",
            "Double URL encoding",
        ],
        difficulty=7,
    ),
    
    WAFVendor.AKAMAI: WAFBypassProfile(
        vendor=WAFVendor.AKAMAI,
        name="Akamai",
        description="Enterprise WAF with strong regex",
        primary_techniques=[
            "triple_url_encode",
            "null_byte_inject",
            "overlong_utf8",
        ],
        secondary_techniques=[
            "space_to_tab",
            "alternate_case",
            "concat_single_quote",
        ],
        chains=[
            ["triple_url_encode", "null_byte_inject"],
            ["overlong_utf8", "space_to_tab"],
        ],
        weaknesses=[
            "Triple encoding slips through",
            "Null bytes confuse parser",
            "Overlong UTF-8 sequences",
        ],
        difficulty=8,
    ),
    
    WAFVendor.IMPERVA: WAFBypassProfile(
        vendor=WAFVendor.IMPERVA,
        name="Imperva/Incapsula",
        description="Signature-based with whitelist approach",
        primary_techniques=[
            "double_url_encode",
            "sql_inline_comment",
            "random_case",
        ],
        secondary_techniques=[
            "unicode_escape",
            "space_to_newline",
            "dash_comment_end",
        ],
        chains=[
            ["double_url_encode", "sql_inline_comment"],
            ["random_case", "space_to_newline"],
        ],
        weaknesses=[
            "Comment injection inside keywords",
            "Case variation bypasses signatures",
        ],
        difficulty=7,
    ),
    
    WAFVendor.AWS_WAF: WAFBypassProfile(
        vendor=WAFVendor.AWS_WAF,
        name="AWS WAF",
        description="Rule-based with managed rules",
        primary_techniques=[
            "random_case",
            "alternate_case",
            "space_to_multiple",
        ],
        secondary_techniques=[
            "url_encode",
            "mysql_bang_comment",
            "space_to_plus",
        ],
        chains=[
            ["random_case", "space_to_multiple"],
            ["url_encode", "alternate_case"],
        ],
        weaknesses=[
            "Case manipulation not well handled",
            "Multiple spaces bypass",
            "Simple encoding bypass",
        ],
        difficulty=5,
    ),
    
    WAFVendor.AZURE_WAF: WAFBypassProfile(
        vendor=WAFVendor.AZURE_WAF,
        name="Azure WAF",
        description="Microsoft Azure WAF service",
        primary_techniques=[
            "unicode_escape",
            "random_case",
            "html_entity_decimal",
        ],
        secondary_techniques=[
            "double_url_encode",
            "space_to_encoded_tab",
        ],
        chains=[
            ["unicode_escape", "random_case"],
            ["html_entity_decimal", "space_to_encoded_tab"],
        ],
        weaknesses=[
            "Unicode handling gaps",
            "Entity encoding bypass",
        ],
        difficulty=6,
    ),
    
    WAFVendor.MODSECURITY: WAFBypassProfile(
        vendor=WAFVendor.MODSECURITY,
        name="ModSecurity",
        description="Open source WAF with CRS rules",
        primary_techniques=[
            "sql_inline_comment",
            "unicode_escape",
            "space_to_comment",
        ],
        secondary_techniques=[
            "html_entity_hex",
            "null_byte_end",
            "mysql_version_comment",
        ],
        chains=[
            ["sql_inline_comment", "space_to_comment"],
            ["unicode_escape", "null_byte_end"],
            ["html_entity_hex", "mysql_version_comment"],
        ],
        weaknesses=[
            "CRS rules are public/known",
            "Paranoia level dependent",
            "Comment injection effective",
        ],
        difficulty=6,
    ),
    
    WAFVendor.SUCURI: WAFBypassProfile(
        vendor=WAFVendor.SUCURI,
        name="Sucuri",
        description="Cloud-based blacklist WAF",
        primary_techniques=[
            "html_entity_hex",
            "random_case",
            "space_to_tab",
        ],
        secondary_techniques=[
            "url_encode",
            "alternate_case",
        ],
        chains=[
            ["html_entity_hex", "random_case"],
        ],
        weaknesses=[
            "Blacklist-based (known patterns)",
            "Case variations effective",
        ],
        difficulty=4,
    ),
    
    WAFVendor.F5_BIGIP: WAFBypassProfile(
        vendor=WAFVendor.F5_BIGIP,
        name="F5 BIG-IP ASM",
        description="Enterprise-grade with ASM signatures",
        primary_techniques=[
            "triple_url_encode",
            "unicode_escape",
            "sql_inline_comment",
        ],
        secondary_techniques=[
            "concat_single_quote",
            "char_function_mysql",
            "space_to_mysql_comment",
        ],
        chains=[
            ["triple_url_encode", "sql_inline_comment"],
            ["unicode_escape", "char_function_mysql"],
        ],
        weaknesses=[
            "Complex encoding bypass",
            "Comment-based evasion",
        ],
        difficulty=8,
    ),
    
    WAFVendor.FORTINET: WAFBypassProfile(
        vendor=WAFVendor.FORTINET,
        name="FortiWeb/FortiGate",
        description="Fortinet security appliance",
        primary_techniques=[
            "double_url_encode",
            "random_case",
            "null_byte_inject",
        ],
        secondary_techniques=[
            "html_entity_decimal",
            "space_to_newline",
        ],
        chains=[
            ["double_url_encode", "random_case"],
        ],
        weaknesses=[
            "Encoding layers bypass",
            "Null byte truncation",
        ],
        difficulty=6,
    ),
    
    WAFVendor.WORDFENCE: WAFBypassProfile(
        vendor=WAFVendor.WORDFENCE,
        name="Wordfence",
        description="WordPress-specific WAF plugin",
        primary_techniques=[
            "url_encode",
            "random_case",
            "space_to_plus",
        ],
        secondary_techniques=[
            "html_entity_named",
            "alternate_case",
        ],
        chains=[
            ["url_encode", "random_case"],
        ],
        weaknesses=[
            "Basic encoding bypass",
            "WordPress specific rules only",
        ],
        difficulty=3,
    ),
    
    WAFVendor.BARRACUDA: WAFBypassProfile(
        vendor=WAFVendor.BARRACUDA,
        name="Barracuda",
        description="Hardware/cloud WAF",
        primary_techniques=[
            "unicode_escape",
            "sql_inline_comment",
            "space_to_tab",
        ],
        secondary_techniques=[
            "double_url_encode",
            "random_case",
        ],
        chains=[
            ["unicode_escape", "sql_inline_comment"],
        ],
        weaknesses=["Comment injection", "Unicode manipulation"],
        difficulty=5,
    ),
    
    WAFVendor.RADWARE: WAFBypassProfile(
        vendor=WAFVendor.RADWARE,
        name="Radware AppWall",
        description="Application delivery controller",
        primary_techniques=["double_url_encode", "random_case", "space_to_comment"],
        secondary_techniques=["unicode_escape"],
        chains=[["double_url_encode", "random_case"]],
        weaknesses=["Encoding bypass"],
        difficulty=6,
    ),
    
    WAFVendor.CITRIX: WAFBypassProfile(
        vendor=WAFVendor.CITRIX,
        name="Citrix NetScaler",
        description="Application delivery controller",
        primary_techniques=["url_encode", "random_case", "space_to_tab"],
        secondary_techniques=["double_url_encode"],
        chains=[["url_encode", "random_case"]],
        weaknesses=["Simple encoding bypass"],
        difficulty=5,
    ),
    
    WAFVendor.FASTLY: WAFBypassProfile(
        vendor=WAFVendor.FASTLY,
        name="Fastly",
        description="CDN with WAF capabilities",
        primary_techniques=["unicode_escape", "double_url_encode"],
        secondary_techniques=["random_case", "space_to_comment"],
        chains=[["unicode_escape", "double_url_encode"]],
        weaknesses=["Unicode handling"],
        difficulty=5,
    ),
    
    WAFVendor.WALLARM: WAFBypassProfile(
        vendor=WAFVendor.WALLARM,
        name="Wallarm",
        description="AI-powered WAF",
        primary_techniques=["triple_url_encode", "overlong_utf8", "sql_inline_comment"],
        secondary_techniques=["unicode_escape", "null_byte_inject"],
        chains=[["triple_url_encode", "sql_inline_comment"]],
        weaknesses=["Complex encoding", "Novel attack patterns"],
        difficulty=8,
    ),
    
    # ==========================================
    # ADDITIONAL 10 WAF PROFILES
    # ==========================================
    
    WAFVendor.COMODO: WAFBypassProfile(
        vendor=WAFVendor.COMODO,
        name="Comodo WAF",
        description="Comodo web application firewall",
        primary_techniques=["url_encode", "random_case", "space_to_tab"],
        secondary_techniques=["double_url_encode", "html_entity_hex"],
        chains=[["url_encode", "random_case"], ["double_url_encode", "space_to_tab"]],
        weaknesses=["Basic encoding bypass", "Case manipulation"],
        difficulty=4,
    ),
    
    WAFVendor.STACKPATH: WAFBypassProfile(
        vendor=WAFVendor.STACKPATH,
        name="StackPath",
        description="CDN with security features",
        primary_techniques=["unicode_escape", "random_case", "space_to_comment"],
        secondary_techniques=["double_url_encode", "sql_inline_comment"],
        chains=[["unicode_escape", "random_case"]],
        weaknesses=["Unicode handling", "CDN caching bypass"],
        difficulty=5,
    ),
    
    WAFVendor.REBLAZE: WAFBypassProfile(
        vendor=WAFVendor.REBLAZE,
        name="Reblaze",
        description="Cloud-native WAF",
        primary_techniques=["triple_url_encode", "null_byte_inject", "unicode_escape"],
        secondary_techniques=["overlong_utf8", "sql_inline_comment"],
        chains=[["triple_url_encode", "null_byte_inject"], ["unicode_escape", "sql_inline_comment"]],
        weaknesses=["Complex encoding layers", "Null byte handling"],
        difficulty=7,
    ),
    
    WAFVendor.SAFEDOG: WAFBypassProfile(
        vendor=WAFVendor.SAFEDOG,
        name="SafeDog",
        description="Chinese WAF solution",
        primary_techniques=["unicode_escape", "double_url_encode", "alternate_case"],
        secondary_techniques=["space_to_newline", "html_entity_decimal"],
        chains=[["unicode_escape", "double_url_encode"]],
        weaknesses=["Unicode bypass", "Encoding handling"],
        difficulty=5,
    ),
    
    WAFVendor.DENYALL: WAFBypassProfile(
        vendor=WAFVendor.DENYALL,
        name="DenyAll",
        description="European WAF solution",
        primary_techniques=["random_case", "sql_inline_comment", "space_to_tab"],
        secondary_techniques=["url_encode", "null_byte_end"],
        chains=[["random_case", "sql_inline_comment"]],
        weaknesses=["Comment injection", "Case variations"],
        difficulty=5,
    ),
    
    WAFVendor.EDGECAST: WAFBypassProfile(
        vendor=WAFVendor.EDGECAST,
        name="EdgeCast/Verizon",
        description="Verizon Digital Media Services",
        primary_techniques=["double_url_encode", "unicode_escape", "random_case"],
        secondary_techniques=["space_to_comment", "html_entity_hex"],
        chains=[["double_url_encode", "unicode_escape"]],
        weaknesses=["Multi-layer encoding", "CDN-specific bypass"],
        difficulty=6,
    ),
    
    WAFVendor.CLOUDBRIC: WAFBypassProfile(
        vendor=WAFVendor.CLOUDBRIC,
        name="Cloudbric",
        description="AI-based WAF from Penta Security",
        primary_techniques=["triple_url_encode", "overlong_utf8", "mysql_version_comment"],
        secondary_techniques=["unicode_escape", "space_to_mixed"],
        chains=[["triple_url_encode", "mysql_version_comment"]],
        weaknesses=["Complex encoding", "AI pattern evasion"],
        difficulty=7,
    ),
    
    WAFVendor.ALIBABA: WAFBypassProfile(
        vendor=WAFVendor.ALIBABA,
        name="Alibaba Cloud WAF",
        description="Alibaba Cloud security",
        primary_techniques=["unicode_escape", "double_url_encode", "sql_inline_comment"],
        secondary_techniques=["random_case", "space_to_newline", "char_function_mysql"],
        chains=[["unicode_escape", "sql_inline_comment"], ["double_url_encode", "random_case"]],
        weaknesses=["Unicode normalization", "Comment injection"],
        difficulty=6,
    ),
    
    WAFVendor.PALO_ALTO: WAFBypassProfile(
        vendor=WAFVendor.PALO_ALTO,
        name="Palo Alto Networks",
        description="Next-gen firewall with WAF",
        primary_techniques=["triple_url_encode", "null_byte_inject", "overlong_utf8"],
        secondary_techniques=["unicode_escape", "sql_inline_comment", "concat_single_quote"],
        chains=[["triple_url_encode", "null_byte_inject"], ["overlong_utf8", "sql_inline_comment"]],
        weaknesses=["Complex multi-layer encoding", "Protocol-level bypass"],
        difficulty=8,
    ),
    
    WAFVendor.INCAPSULA: WAFBypassProfile(
        vendor=WAFVendor.INCAPSULA,
        name="Incapsula (Imperva)",
        description="Alias for Imperva cloud WAF",
        primary_techniques=["double_url_encode", "sql_inline_comment", "random_case"],
        secondary_techniques=["unicode_escape", "space_to_newline", "mysql_version_comment"],
        chains=[["double_url_encode", "sql_inline_comment"], ["random_case", "mysql_version_comment"]],
        weaknesses=["Comment injection", "Case manipulation", "Double encoding"],
        difficulty=7,
    ),
}

# Add generic profile for unknown WAFs
WAF_PROFILES[WAFVendor.UNKNOWN] = WAFBypassProfile(
    vendor=WAFVendor.UNKNOWN,
    name="Unknown WAF",
    description="Generic bypass for unknown WAFs",
    primary_techniques=[
        "url_encode",
        "double_url_encode",
        "random_case",
        "sql_inline_comment",
    ],
    secondary_techniques=[
        "unicode_escape",
        "space_to_comment",
        "null_byte_inject",
    ],
    chains=[
        ["url_encode", "random_case"],
        ["double_url_encode", "sql_inline_comment"],
    ],
    weaknesses=["Try common techniques"],
    difficulty=5,
)

WAF_PROFILES[WAFVendor.NONE] = WAFBypassProfile(
    vendor=WAFVendor.NONE,
    name="No WAF",
    description="No WAF detected",
    primary_techniques=[],
    secondary_techniques=[],
    chains=[],
    weaknesses=["No protection"],
    difficulty=1,
)


def get_bypass_profile(vendor: WAFVendor) -> WAFBypassProfile:
    """Get bypass profile for a WAF vendor."""
    return WAF_PROFILES.get(vendor, WAF_PROFILES[WAFVendor.UNKNOWN])


def get_techniques_for_waf(vendor: WAFVendor) -> List[str]:
    """Get all techniques for a WAF (primary + secondary)."""
    profile = get_bypass_profile(vendor)
    return profile.primary_techniques + profile.secondary_techniques


def get_chains_for_waf(vendor: WAFVendor) -> List[List[str]]:
    """Get technique chains for a WAF."""
    profile = get_bypass_profile(vendor)
    return profile.chains


__all__ = [
    'WAFBypassProfile', 'WAF_PROFILES',
    'get_bypass_profile', 'get_techniques_for_waf', 'get_chains_for_waf',
]
