"""
Dynamic Encoding Chain Generator.

Builds multi-layer encoding chains tailored to specific WAFs.
Learns from SmartClient feedback to optimize chain selection.
"""

import logging
import random
from typing import Any, Dict, List, Optional, Tuple

from src.evasion.techniques import apply_chain, get_all_technique_names, apply_technique

logger = logging.getLogger(__name__)

# WAF-specific encoding chain profiles
WAF_CHAIN_PROFILES: Dict[str, List[List[str]]] = {
    "cloudflare": [
        ["unicode_escape_js", "url_encode", "tab_replace"],
        ["html_entity_hex", "double_url_encode", "inline_comment_sql"],
        ["fullwidth_unicode", "newline_replace", "url_encode"],
        ["base64_encode", "url_encode_all"],
        ["homoglyph_replace", "tab_replace", "url_encode"],
    ],
    "akamai": [
        ["double_url_encode", "tab_replace", "inline_comment_sql"],
        ["unicode_escape_percent", "mixed_whitespace", "url_encode"],
        ["html_entity_decimal", "newline_replace", "double_url_encode"],
        ["mysql_version_comment", "random_case", "url_encode"],
        ["utf8_overlong", "tab_replace"],
    ],
    "aws_waf": [
        ["url_encode_all", "tab_replace", "inline_comment_sql"],
        ["html_entity_encode", "double_url_encode"],
        ["unicode_escape_percent", "newline_replace"],
        ["nested_comment", "random_case", "url_encode"],
        ["chunk_payload", "url_encode"],
    ],
    "modsecurity": [
        ["inline_comment_sql", "random_case", "url_encode"],
        ["mysql_version_comment", "tab_replace", "double_url_encode"],
        ["multiline_comment_break", "mixed_whitespace", "url_encode_all"],
        ["string_concat_sql", "inline_comment_sql", "url_encode"],
        ["null_byte_middle", "url_encode"],
    ],
    "imperva": [
        ["unicode_escape_js", "double_url_encode", "tab_replace"],
        ["fullwidth_unicode", "url_encode_all"],
        ["html_entity_hex", "newline_replace", "triple_url_encode"],
        ["homoglyph_replace", "inline_comment_sql", "url_encode"],
        ["utf8_overlong", "mixed_whitespace"],
    ],
    "f5_bigip": [
        ["double_url_encode", "inline_comment_sql", "random_case"],
        ["html_entity_decimal", "tab_replace", "url_encode"],
        ["unicode_escape_percent", "null_byte_prefix", "url_encode"],
        ["mysql_version_comment", "newline_replace"],
    ],
    "generic": [
        ["url_encode", "tab_replace"],
        ["double_url_encode"],
        ["html_entity_encode", "url_encode"],
        ["random_case", "inline_comment_sql"],
        ["unicode_escape_js", "url_encode"],
        ["base64_encode"],
    ],
}

# Vuln-type specific technique preferences
VULN_TECHNIQUE_BIAS: Dict[str, List[str]] = {
    "sqli": ["inline_comment_sql", "mysql_version_comment", "string_concat_sql", "random_case", "nested_comment"],
    "xss": ["html_entity_encode", "html_entity_hex", "unicode_escape_js", "js_comment_wrap", "string_concat_js"],
    "lfi": ["url_encode", "double_url_encode", "triple_url_encode", "null_byte_suffix", "utf8_overlong"],
    "rce": ["tab_replace", "newline_replace", "null_byte_middle", "base64_encode", "chunk_payload"],
    "ssrf": ["url_encode_all", "double_url_encode", "unicode_escape_percent"],
}


class EncodingChainGenerator:
    """
    Generates and manages encoding chains for WAF bypass.

    Features:
    - WAF-specific chain profiles
    - Vulnerability-type aware chain selection
    - Learning from success/failure feedback
    - Dynamic chain mutation
    """

    def __init__(self):
        self._all_techniques = get_all_technique_names()
        self._success_history: Dict[str, List[Tuple[List[str], int]]] = {}  # waf -> [(chain, success_count)]
        self._failure_history: Dict[str, List[List[str]]] = {}

    def get_chains(
        self,
        waf_type: str = "generic",
        vuln_type: str = "generic",
        count: int = 5,
    ) -> List[List[str]]:
        """
        Get encoding chains optimized for a specific WAF and vuln type.

        Args:
            waf_type: Detected WAF (cloudflare, akamai, aws_waf, modsecurity, etc.)
            vuln_type: Vulnerability type (sqli, xss, lfi, rce, ssrf)
            count: Number of chains to return

        Returns:
            List of encoding chains (each chain is a list of technique names)
        """
        waf_key = waf_type.lower().replace(" ", "_").replace("-", "_")
        
        # Start with WAF-specific profiles
        base_chains = list(WAF_CHAIN_PROFILES.get(waf_key, WAF_CHAIN_PROFILES["generic"]))
        
        # Add vuln-type biased chains
        vuln_techs = VULN_TECHNIQUE_BIAS.get(vuln_type, [])
        if vuln_techs:
            for _ in range(2):
                chain = random.sample(vuln_techs, min(3, len(vuln_techs)))
                # Add an encoding layer
                chain.append(random.choice(["url_encode", "double_url_encode", "url_encode_all"]))
                base_chains.append(chain)

        # Add learned successful chains
        successful = self._success_history.get(waf_key, [])
        if successful:
            # Sort by success count, take the best
            successful.sort(key=lambda x: x[1], reverse=True)
            for chain, _ in successful[:3]:
                base_chains.insert(0, chain)  # Prioritize proven chains

        # Filter out known failures
        failed = set(tuple(c) for c in self._failure_history.get(waf_key, []))
        base_chains = [c for c in base_chains if tuple(c) not in failed]

        # Validate all techniques exist
        valid_chains = []
        for chain in base_chains:
            valid = [t for t in chain if t in self._all_techniques]
            if valid:
                valid_chains.append(valid)

        return valid_chains[:count]

    def apply_chain(self, payload: str, chain: List[str]) -> str:
        """Apply an encoding chain to a payload."""
        return apply_chain(payload, chain)

    def apply_best_chain(
        self,
        payload: str,
        waf_type: str = "generic",
        vuln_type: str = "generic",
    ) -> Tuple[str, List[str]]:
        """
        Apply the best encoding chain and return (mutated_payload, chain_used).
        """
        chains = self.get_chains(waf_type, vuln_type, count=1)
        if not chains:
            return payload, []
        
        chain = chains[0]
        mutated = self.apply_chain(payload, chain)
        return mutated, chain

    def record_success(self, waf_type: str, chain: List[str]) -> None:
        """Record a successful chain for learning."""
        key = waf_type.lower().replace(" ", "_").replace("-", "_")
        if key not in self._success_history:
            self._success_history[key] = []
        
        # Increment count if chain already recorded
        for i, (existing, count) in enumerate(self._success_history[key]):
            if existing == chain:
                self._success_history[key][i] = (chain, count + 1)
                return
        self._success_history[key].append((chain, 1))

    def record_failure(self, waf_type: str, chain: List[str]) -> None:
        """Record a failed chain to avoid repeating."""
        key = waf_type.lower().replace(" ", "_").replace("-", "_")
        if key not in self._failure_history:
            self._failure_history[key] = []
        self._failure_history[key].append(chain)
        # Keep last 50 failures
        self._failure_history[key] = self._failure_history[key][-50:]

    def generate_random_chain(self, length: int = 3) -> List[str]:
        """Generate a random encoding chain for exploration."""
        return random.sample(self._all_techniques, min(length, len(self._all_techniques)))
