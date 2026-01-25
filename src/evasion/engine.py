"""
Evasion Engine - Core Evasion Logic

Simplifies the previous complex pipeline architecture into a single, efficient engine.
Handles WAF detection, strategy selection, and payload mutation in a linear flow.
"""

import logging
import random
from typing import Dict, Any, Optional, List
import httpx

from .types import EvasionStrategy, EvasionResult

logger = logging.getLogger(__name__)

class EvasionEngine:
    """
    Core engine for handling WAF evasion.
    
    Replaces the over-engineered 'Middleware Pipeline' with a direct,
    testable implementation of evasion logic.
    """
    
    def __init__(self, client: httpx.AsyncClient, config: Dict[str, Any] = None):
        self.client = client
        self.config = config or {}
        
        # Lazy loaded components
        self._waf_prober = None
        self._header_generator = None
        self._polyglot_engine = None
        
    async def process_payload(
        self, 
        payload: str, 
        vuln_type: str, 
        target_url: str
    ) -> Dict[str, Any]:
        """
        Process a payload through the evasion engine.
        
        Steps:
        1. Detect WAF (if not cached)
        2. Select Strategy
        3. Mutate Payload (if needed)
        4. Generate Evasive Headers
        
        Returns:
            Dict containing:
            - final_payload: The mutated payload to send
            - headers: Headers to use for the request
            - meta: Metadata about evasion steps taken
        """
        meta = {}
        
        # 1. WAF Detection
        waf_type = "none"
        if self.config.get("enable_waf_check", True):
            waf_type = await self._detect_waf(target_url)
            meta['waf_detected'] = waf_type
            
        # 2. Strategy Selection
        strategy = self._select_strategy(waf_type)
        meta['strategy'] = strategy
        
        # 3. Payload Mutation
        final_payload = payload
        if strategy == "polyglot":
            final_payload = self._mutate_payload(payload, vuln_type, waf_type)
            meta['mutation'] = "polyglot"
            
        # 4. Header Generation
        headers = self._generate_headers(target_url)
        
        return {
            "payload": final_payload,
            "headers": headers,
            "meta": meta
        }

    async def _detect_waf(self, url: str) -> str:
        """Detect WAF presence."""
        try:
            if not self._waf_prober:
                from .waf_prober import WAFProber
                self._waf_prober = WAFProber(self.client)
            
            result = await self._waf_prober.probe(url)
            return result.waf_type if result.waf_detected else "none"
        except Exception as e:
            logger.warning(f"WAF detection failed: {e}")
            return "none"

    def _select_strategy(self, waf_type: str) -> str:
        """Heuristic strategy selection."""
        # Simple heuristics allow for predictable testing
        if waf_type in ["cloudflare", "akamai"]:
            return "polyglot" # Aggressive mutation needed
        if waf_type != "none":
            return "polyglot"
        return "standard"

    def _mutate_payload(self, payload: str, vuln_type: str, waf_type: str) -> str:
        """Apply mutations using Polyglot Engine."""
        try:
            if not self._polyglot_engine:
                from .polyglot import PolyglotMutationEngine
                self._polyglot_engine = PolyglotMutationEngine()
            
            mutations = self._polyglot_engine.mutate(
                payload, 
                vuln_type, 
                waf_type=waf_type,
                max_mutations=1
            )
            return mutations[0] if mutations else payload
        except Exception as e:
            logger.warning(f"Payload mutation failed: {e}")
            return payload

    def _generate_headers(self, url: str) -> Dict[str, str]:
        """Generate browser-mimicking headers."""
        try:
            if not self._header_generator:
                # Rename happened physically, import might need adjustment based on file rename
                # For now assuming file rename to header_generator.py will happen
                try: 
                    from .header_generator import HeaderGenerator
                    self._header_generator = HeaderGenerator()
                except ImportError:
                     # Fallback to old name if rename hasn't happened yet context-wise
                    from .behavior_fingerprint import BehavioralFingerprint
                    self._header_generator = BehavioralFingerprint()

            return self._header_generator.get_headers(url)
        except Exception:
            return {"User-Agent": "V-8 Scanner/1.0"}
