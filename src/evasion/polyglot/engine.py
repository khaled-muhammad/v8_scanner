"""
Polyglot Mutation Engine - Core Engine

Intelligent payload mutation with WAF-aware adaptation.

Author: V-8 Security Research Team
"""

import logging
import random
import re
import secrets
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Set

from src.evasion.techniques import (
    ALL_TECHNIQUES,
    TechniqueCategory,
    get_technique,
    apply_technique
)

from .types import VulnerabilityType, MutationResult
from .payloads import get_payloads_for_type
from .waf_rules import WAF_BYPASS_RULES, FILTER_BYPASS_PATTERNS

logger = logging.getLogger(__name__)


# =========================================================================
# WAF STRATEGIES - Intelligent WAF-specific bypass configurations
# =========================================================================

WAF_STRATEGIES: Dict[str, Dict[str, any]] = {
    "cloudflare": {
        "priority_techniques": ["unicode_escape", "double_encode", "case_swap", "comment_inject_sql"],
        "base_depth": 7,
        "max_depth": 10,
        "timing_jitter": 2.0,
        "notes": "ML-based detection, aggressive blocking"
    },
    "akamai": {
        "priority_techniques": ["triple_encode", "null_byte", "tab_inject", "html_entity_mix"],
        "base_depth": 6,
        "max_depth": 9,
        "timing_jitter": 1.5,
        "notes": "Strong regex, blocks encoded attacks"
    },
    "imperva": {
        "priority_techniques": ["double_encode", "unicode_escape", "comment_inject_sql"],
        "base_depth": 5,
        "max_depth": 8,
        "timing_jitter": 1.0,
        "notes": "Signature-based, whitelist approach"
    },
    "aws_waf": {
        "priority_techniques": ["double_encode", "case_swap", "whitespace_vary"],
        "base_depth": 4,
        "max_depth": 7,
        "timing_jitter": 0.8,
        "notes": "Rule-based, managed rules"
    },
    "modsecurity": {
        "priority_techniques": ["unicode_escape", "comment_inject_sql", "null_byte", "keyword_split"],
        "base_depth": 4,
        "max_depth": 7,
        "timing_jitter": 0.5,
        "notes": "CRS rules, configurable paranoia"
    },
    "f5_bigip": {
        "priority_techniques": ["triple_encode", "unicode_escape", "comment_inject_sql", "keyword_split"],
        "base_depth": 6,
        "max_depth": 9,
        "timing_jitter": 1.2,
        "notes": "Enterprise-grade ASM"
    },
    "sucuri": {
        "priority_techniques": ["html_entity_mix", "case_swap", "whitespace_vary"],
        "base_depth": 3,
        "max_depth": 6,
        "timing_jitter": 0.5,
        "notes": "Cloud-based, blacklist patterns"
    },
    "unknown": {
        "priority_techniques": ["double_encode", "unicode_escape", "case_swap", "comment_inject_sql"],
        "base_depth": 5,
        "max_depth": 8,
        "timing_jitter": 1.0,
        "notes": "Default fallback strategy"
    },
    "none": {
        "priority_techniques": ["case_swap", "whitespace_vary"],
        "base_depth": 2,
        "max_depth": 4,
        "timing_jitter": 0.3,
        "notes": "No WAF detected"
    }
}


class PolyglotMutationEngine:
    """
    Intelligent Payload Mutation Engine.
    
    Features:
    - WAF-aware adaptive mutation
    - Feedback-driven technique selection
    - Dynamic depth adjustment
    """
    
    def __init__(self):
        """Initialize the Polyglot Mutation Engine."""
        self._mutation_cache: Dict[str, List[str]] = {}
        self._techniques = self._build_technique_registry()
        self._blocked_count: Dict[str, int] = {}  # Track blocks per WAF
        logger.info("[PolyglotEngine] Initialized with WAF-aware strategies")
    
    def _build_technique_registry(self) -> Dict[str, Callable[[str], str]]:
        """Build registry of mutation techniques from evasion library."""
        # Clean existing registry
        techniques = {}
        
        # Import all techniques from library
        for name, func in ALL_TECHNIQUES.items():
            techniques[name] = func
            
        logger.debug(f"[Polyglot] Registered {len(techniques)} evasion techniques from library")
        return techniques

    
    # =========================================================================
    # CORE METHODS
    # =========================================================================
    
    def mutate(
        self,
        payload: str,
        vuln_type: str,
        waf_type: Optional[str] = None,
        depth: Optional[int] = None,
        max_mutations: int = 50
    ) -> List[str]:
        """
        Generate mutations of a payload with WAF-aware adaptation.
        
        Args:
            payload: Base payload to mutate
            vuln_type: Vulnerability type (sqli, xss, etc.)
            waf_type: Detected WAF type (cloudflare, akamai, etc.)
            depth: Override depth (auto-calculated if None)
            max_mutations: Maximum mutations to return
            
        Returns:
            List of mutated payloads, prioritized by WAF strategy
        """
        mutations: Set[str] = {payload}
        waf = (waf_type or "unknown").lower()
        
        # Get WAF-specific strategy
        strategy = WAF_STRATEGIES.get(waf, WAF_STRATEGIES["unknown"])
        
        # Calculate adaptive depth
        if depth is None:
            depth = self._calculate_adaptive_depth(waf, strategy)
        
        # Get prioritized techniques for this WAF
        techniques = self._get_techniques_for_waf(waf, strategy)
        
        # Phase 1: Apply priority techniques (from WAF strategy)
        priority_techniques = strategy.get("priority_techniques", [])
        for technique_name in priority_techniques:
            if technique_name in self._techniques:
                try:
                    mutated = self._techniques[technique_name](payload)
                    if mutated:
                        mutations.add(mutated)
                except Exception as e:
                    logger.debug(f"[PolyglotEngine] Technique {technique_name} failed: {e}")
        
        # Phase 2: Apply standard techniques
        for technique_name in techniques:
            if technique_name in self._techniques:
                try:
                    mutated = self._techniques[technique_name](payload)
                    if mutated:
                        mutations.add(mutated)
                except Exception as e:
                    logger.debug(f"[PolyglotEngine] Technique {technique_name} failed: {e}")
        
        # Phase 3: Apply combined techniques (based on depth)
        if depth >= 2:
            current_payloads = list(mutations)[:20]
            for p in current_payloads:
                for technique_name in priority_techniques[:5]:
                    if technique_name in self._techniques:
                        try:
                            mutated = self._techniques[technique_name](p)
                            if mutated and mutated not in mutations:
                                mutations.add(mutated)
                        except Exception as e:  # noqa: BLE001
                            pass  # Logged above or intentional skip
        
        # Phase 4: Deep mutations for aggressive WAFs (depth >= 4)
        if depth >= 4:
            for p in list(mutations)[:10]:
                # Chain two techniques
                for t1 in priority_techniques[:3]:
                    for t2 in priority_techniques[:3]:
                        if t1 != t2 and t1 in self._techniques and t2 in self._techniques:
                            try:
                                m1 = self._techniques[t1](p)
                                if m1:
                                    m2 = self._techniques[t2](m1)
                                    if m2 and m2 not in mutations:
                                        mutations.add(m2)
                            except Exception:  # noqa: BLE001
                                pass
        
        # Apply filter bypass patterns
        mutations.update(self._apply_filter_bypasses(payload))
        
        # Add context-specific payloads
        context_payloads = get_payloads_for_type(vuln_type)[:10]
        mutations.update(context_payloads)
        
        result = list(mutations)[:max_mutations]
        logger.debug(f"[PolyglotEngine] Generated {len(result)} mutations for {vuln_type} (WAF: {waf}, depth: {depth})")
        return result
    
    def _calculate_adaptive_depth(self, waf_type: str, strategy: Dict) -> int:
        """Calculate mutation depth based on WAF type and history."""
        base_depth = strategy.get("base_depth", 5)
        max_depth = strategy.get("max_depth", 8)
        
        # Increase depth if we've been blocked
        blocked = self._blocked_count.get(waf_type, 0)
        
        if blocked > 5:
            return max_depth
        elif blocked > 3:
            return min(base_depth + 2, max_depth)
        elif blocked > 1:
            return base_depth + 1
        
        return base_depth
    
    def record_block(self, waf_type: str) -> None:
        """Record that a payload was blocked by WAF."""
        waf = waf_type.lower()
        self._blocked_count[waf] = self._blocked_count.get(waf, 0) + 1
        logger.debug(f"[PolyglotEngine] Block recorded for {waf}: {self._blocked_count[waf]} total")
    
    def get_timing_jitter(self, waf_type: str) -> float:
        """Get recommended timing jitter for a WAF type."""
        waf = (waf_type or "unknown").lower()
        strategy = WAF_STRATEGIES.get(waf, WAF_STRATEGIES["unknown"])
        return strategy.get("timing_jitter", 1.0)

    
    def generate_all(
        self,
        vuln_type: str,
        waf_type: Optional[str] = None,
        max_count: int = 100
    ) -> List[str]:
        """Generate all payloads for a vulnerability type."""
        payloads: List[str] = []
        base_payloads = get_payloads_for_type(vuln_type)
        
        for base in base_payloads[:max(10, max_count // 10)]:
            mutations = self.mutate(base, vuln_type, waf_type=waf_type, depth=2, max_mutations=10)
            payloads.extend(mutations)
            if len(payloads) >= max_count:
                break
        
        # Deduplicate
        seen: Set[str] = set()
        result: List[str] = []
        for p in payloads:
            if p not in seen:
                seen.add(p)
                result.append(p)
                if len(result) >= max_count:
                    break
        return result
    
    def adaptive_mutate(self, payload: str, blocked_patterns: List[str]) -> List[str]:
        """Generate mutations that avoid blocked patterns."""
        mutations: List[str] = []
        current = payload
        
        for pattern in blocked_patterns:
            if pattern in FILTER_BYPASS_PATTERNS:
                for alt in FILTER_BYPASS_PATTERNS[pattern]:
                    mutated = current.replace(pattern, alt)
                    if mutated != current:
                        mutations.append(mutated)
                        current = mutated
        
        if not mutations:
            mutations = self.mutate(payload, "generic", depth=3)
        return mutations
    
    def generate(self, base_payload: str, vuln_type: str, waf_type: Optional[str] = None) -> List[str]:
        """API-compatible method (replaces AIPayloadEngine.generate)."""
        return self.mutate(base_payload, vuln_type, waf_type=waf_type, max_mutations=20)
    
    # Alias for backward compatibility
    def _get_context_payloads(self, vuln_type: str) -> List[str]:
        """Get base payloads for a vulnerability type."""
        return get_payloads_for_type(vuln_type)
    
    # =========================================================================
    # HELPERS
    # =========================================================================
    
    def _get_techniques_for_waf(self, waf_type: Optional[str], strategy: Optional[Dict] = None) -> List[str]:
        """Get techniques for a WAF type, prioritizing strategy if provided."""
        if not waf_type or waf_type == "none":
            waf_type = "unknown"
        waf_type = waf_type.lower()
        
        # If strategy provided, use its techniques
        if strategy:
            return strategy.get("priority_techniques", []) + list(self._techniques.keys())
        
        # Fall back to WAF_BYPASS_RULES
        rules = WAF_BYPASS_RULES.get(waf_type, WAF_BYPASS_RULES.get("unknown", {}))
        techniques = []
        techniques.extend(rules.get("encodings", []))
        techniques.extend(rules.get("obfuscations", []))
        return techniques

    
    def _apply_filter_bypasses(self, payload: str) -> List[str]:
        bypasses: List[str] = []
        for pattern, alternatives in FILTER_BYPASS_PATTERNS.items():
            if pattern.lower() in payload.lower():
                for alt in alternatives[:3]:
                    bypassed = re.sub(re.escape(pattern), alt, payload, flags=re.IGNORECASE)
                    if bypassed != payload:
                        bypasses.append(bypassed)
        return bypasses


# Singleton
_polyglot_instance: Optional[PolyglotMutationEngine] = None


def get_polyglot_engine() -> PolyglotMutationEngine:
    """Get or create Polyglot engine singleton."""
    global _polyglot_instance
    if _polyglot_instance is None:
        _polyglot_instance = PolyglotMutationEngine()
    return _polyglot_instance


# Backward compatibility
AIPayloadEngine = PolyglotMutationEngine

__all__ = ['PolyglotMutationEngine', 'get_polyglot_engine', 'AIPayloadEngine']
