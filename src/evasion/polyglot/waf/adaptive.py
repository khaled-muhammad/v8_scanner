"""
Adaptive WAF Bypass - Intelligent evasion engine

Automatically tries different techniques until bypass succeeds.

Author: V-8 Security Research Team
"""

from typing import List, Dict, Optional, Callable, Set
from dataclasses import dataclass, field
import logging

from .fingerprint import WAFVendor, WAFFingerprint, get_waf_fingerprinter
from .bypass import get_bypass_profile, get_techniques_for_waf, get_chains_for_waf

logger = logging.getLogger(__name__)


@dataclass
class BypassAttempt:
    """Record of a bypass attempt."""
    payload: str
    technique: str
    waf: WAFVendor
    success: bool
    response_code: int = 0


@dataclass
class BypassResult:
    """Result of adaptive bypass."""
    original_payload: str
    bypassed_payload: str
    techniques_used: List[str]
    waf_detected: WAFVendor
    success: bool
    attempts: int


class AdaptiveBypass:
    """
    Adaptive WAF bypass engine.
    
    Logic:
    1. Detect WAF type
    2. Get techniques for that WAF
    3. Try techniques in order (fastest first)
    4. Chain techniques if single fails
    5. Record what works for future use
    
    Usage:
        adaptive = AdaptiveBypass()
        
        # With auto WAF detection
        result = adaptive.bypass(
            payload="' OR 1=1--",
            headers={"cf-ray": "abc123"},
            test_func=lambda p: not is_blocked(p)
        )
        
        # With known WAF
        result = adaptive.bypass_for_waf(
            payload="' OR 1=1--",
            waf=WAFVendor.CLOUDFLARE,
            test_func=check_if_works
        )
    """
    
    def __init__(self):
        self.fingerprinter = get_waf_fingerprinter()
        self._success_cache: Dict[WAFVendor, List[str]] = {}
        self._technique_functions: Dict[str, Callable] = {}
        self._load_techniques()
    
    def _load_techniques(self):
        """Load technique functions from techniques module."""
        try:
            from ..techniques import ALL_TECHNIQUES
            self._technique_functions = ALL_TECHNIQUES
        except ImportError:
            logger.warning("[AdaptiveBypass] Could not load techniques module")
    
    def bypass(
        self,
        payload: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        cookies: Optional[Dict[str, str]] = None,
        test_func: Optional[Callable[[str], bool]] = None,
        max_attempts: int = 30,
    ) -> BypassResult:
        """
        Attempt to bypass WAF with adaptive technique selection.
        
        Args:
            payload: Original payload
            headers: Response headers (for WAF detection)
            body: Response body (for WAF detection) 
            cookies: Cookies (for WAF detection)
            test_func: Function that returns True if payload bypasses WAF
            max_attempts: Maximum techniques to try
            
        Returns:
            BypassResult with bypassed payload and techniques used
        """
        # Detect WAF
        waf_fp = self.fingerprinter.detect(headers, body, cookies)
        
        return self.bypass_for_waf(
            payload=payload,
            waf=waf_fp.vendor,
            test_func=test_func,
            max_attempts=max_attempts,
        )
    
    def bypass_for_waf(
        self,
        payload: str,
        waf: WAFVendor,
        test_func: Optional[Callable[[str], bool]] = None,
        max_attempts: int = 30,
    ) -> BypassResult:
        """Bypass for a known WAF type."""
        attempts = 0
        techniques_tried: List[str] = []
        
        # Get profile for this WAF
        profile = get_bypass_profile(waf)
        
        # Order: cached success > primary > secondary > chains
        techniques_to_try = []
        
        # Add cached successful techniques first
        if waf in self._success_cache:
            techniques_to_try.extend(self._success_cache[waf])
        
        # Add profile techniques
        techniques_to_try.extend(profile.primary_techniques)
        techniques_to_try.extend(profile.secondary_techniques)
        
        # Remove duplicates while preserving order
        seen: Set[str] = set()
        unique_techniques = []
        for t in techniques_to_try:
            if t not in seen:
                seen.add(t)
                unique_techniques.append(t)
        
        # Try single techniques
        for technique in unique_techniques[:max_attempts]:
            attempts += 1
            modified = self._apply_technique(payload, technique)
            techniques_tried.append(technique)
            
            if test_func is None or test_func(modified):
                # Success! Cache for future
                self._cache_success(waf, technique)
                return BypassResult(
                    original_payload=payload,
                    bypassed_payload=modified,
                    techniques_used=[technique],
                    waf_detected=waf,
                    success=True,
                    attempts=attempts,
                )
        
        # Try chains
        for chain in profile.chains:
            if attempts >= max_attempts:
                break
            
            attempts += 1
            modified = self._apply_chain(payload, chain)
            techniques_tried.extend(chain)
            
            if test_func is None or test_func(modified):
                self._cache_success(waf, chain[0])  # Cache first technique
                return BypassResult(
                    original_payload=payload,
                    bypassed_payload=modified,
                    techniques_used=chain,
                    waf_detected=waf,
                    success=True,
                    attempts=attempts,
                )
        
        # Failed - return best effort
        return BypassResult(
            original_payload=payload,
            bypassed_payload=payload,
            techniques_used=techniques_tried,
            waf_detected=waf,
            success=False,
            attempts=attempts,
        )
    
    def generate_bypasses(
        self,
        payload: str,
        waf: WAFVendor,
        max_variations: int = 50,
    ) -> List[str]:
        """
        Generate multiple bypass variations without testing.
        
        Returns list of modified payloads to try.
        """
        results: Set[str] = {payload}
        profile = get_bypass_profile(waf)
        
        # Single techniques
        for technique in profile.primary_techniques + profile.secondary_techniques:
            if len(results) >= max_variations:
                break
            modified = self._apply_technique(payload, technique)
            if modified != payload:
                results.add(modified)
        
        # Chains
        for chain in profile.chains:
            if len(results) >= max_variations:
                break
            modified = self._apply_chain(payload, chain)
            if modified != payload:
                results.add(modified)
        
        return list(results)[:max_variations]
    
    def _apply_technique(self, payload: str, technique: str) -> str:
        """Apply a single technique."""
        if technique in self._technique_functions:
            try:
                return self._technique_functions[technique](payload)
            except Exception as e:
                logger.debug(f"Technique {technique} failed: {e}")
        return payload
    
    def _apply_chain(self, payload: str, chain: List[str]) -> str:
        """Apply techniques in sequence."""
        result = payload
        for technique in chain:
            result = self._apply_technique(result, technique)
        return result
    
    def _cache_success(self, waf: WAFVendor, technique: str):
        """Cache successful technique for future use."""
        if waf not in self._success_cache:
            self._success_cache[waf] = []
        if technique not in self._success_cache[waf]:
            self._success_cache[waf].insert(0, technique)  # Add to front
            # Keep cache small
            self._success_cache[waf] = self._success_cache[waf][:5]


# Singleton
_adaptive: Optional[AdaptiveBypass] = None


def get_adaptive_bypass() -> AdaptiveBypass:
    global _adaptive
    if _adaptive is None:
        _adaptive = AdaptiveBypass()
    return _adaptive


__all__ = ['BypassAttempt', 'BypassResult', 'AdaptiveBypass', 'get_adaptive_bypass']
