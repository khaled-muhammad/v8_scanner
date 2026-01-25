"""
Evasion Pipeline - Core Orchestration Engine.

This module implements the functional EvasionPipeline that replaces the 
previous 'None' placeholder. It manages the application of mutation 
strategies and fragmentation based on WAF detection results.

Author: V-8 Security Research Team
"""

import logging
from typing import Dict, List, Optional, Any
from dataclasses import dataclass

from .techniques import apply_chain, get_all_technique_names
from .advanced_mutator import StandardPayloadMutator
from .waf_prober import WAFProber, WAFProbeResult
from .grammar_engine import GrammarEngine

logger = logging.getLogger(__name__)

@dataclass
class EvasionResult:
    success: bool
    payload: str
    strategy: str
    waf_type: str
    confidence: float

class EvasionPipeline:
    """
    Orchestrates multiple evasion techniques to bypass modern WAFs.
    """
    
    def __init__(
        self, 
        client: Any,
        enable_waf_detection: bool = True,
        enable_strategy_selection: bool = True,
        enable_payload_transform: bool = True
    ):
        self.client = client
        self.enable_detection = enable_waf_detection
        self.enable_strategy = enable_strategy_selection
        self.enable_transform = enable_payload_transform
        
        self.prober = WAFProber(client)
        self.mutator = StandardPayloadMutator()
        self.grammar_engine = GrammarEngine()
        self._waf_cache: Dict[str, WAFProbeResult] = {}

    async def initialize(self):
        """Initialize pipeline resources."""
        logger.info("Initializing Evasion Pipeline...")
        return self

    async def execute_scan(
        self, 
        url: str, 
        payload: str, 
        vuln_type: str,
        param: str = 'id'
    ) -> EvasionResult:
        """
        Execute a scan attempt with applied evasion strategies.
        """
        # 1. Detect WAF
        waf_result = await self.prober.probe(url, param)
        
        # 2. Select Strategy
        strategy = self._select_strategy(waf_result, vuln_type)
        
        # 3. Apply Mutations
        final_payload = payload
        if self.enable_transform:
            final_payload = self._apply_mutations(payload, strategy, vuln_type)
        
        return EvasionResult(
            success=True,
            payload=final_payload,
            strategy=strategy,
            waf_type=waf_result.waf_type,
            confidence=waf_result.confidence
        )

    def _select_strategy(self, waf: WAFProbeResult, vuln_type: str) -> str:
        """Select evasion strategy based on WAF type."""
        if not waf.waf_detected:
            return "stealth_baseline"
        
        strategies = {
            'cloudflare': 'unicode_mixed_encoding',
            'aws_waf': 'fragmentation_newline',
            'akamai': 'double_url_encode_all',
            'imperva': 'null_byte_comment_mix'
        }
        
        return strategies.get(waf.waf_type, "dynamic_rotation")

    def _apply_mutations(self, payload: str, strategy: str, vuln_type: str) -> str:
        """Internal mutation dispatcher with Grammar Engine support."""
        if vuln_type == "sqli":
            # Grammar-based mutation for SQLi (Professional Tier)
            mutations = self.grammar_engine.generate_sqli_bypass(payload)
            return mutations[0] if mutations else payload
            
        # Mapping strategies to chains of techniques
        chains = {
            'unicode_mixed_encoding': ['unicode_escape_js', 'random_case'],
            'double_url_encode_all': ['double_url_encode'],
            'null_byte_comment_mix': ['null_byte_middle', 'inline_comment_sql']
        }
        
        techniques = chains.get(strategy, [])
        if techniques:
            return apply_chain(payload, techniques)
        
        # Fallback to context-aware mutation
        mutations = self.mutator.generate_legendary_mutations(payload, count=1, context=vuln_type)
        return mutations[0] if mutations else payload

__all__ = ['EvasionPipeline', 'EvasionResult']
