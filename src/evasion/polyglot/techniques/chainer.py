"""
Technique Chaining - Apply multiple techniques in sequence

Author: V-8 Security Research Team
"""

from typing import List, Callable, Dict, Optional, Set
import random
import logging

from .encoding import ENCODING_TECHNIQUES
from .case import CASE_TECHNIQUES
from .whitespace import WHITESPACE_TECHNIQUES
from .comments import COMMENT_TECHNIQUES
from .special import SPECIAL_TECHNIQUES
from .splitting import SPLITTING_TECHNIQUES

logger = logging.getLogger(__name__)


# Combine all techniques
ALL_TECHNIQUES: Dict[str, Callable[[str], str]] = {}
ALL_TECHNIQUES.update(ENCODING_TECHNIQUES)
ALL_TECHNIQUES.update(CASE_TECHNIQUES)
ALL_TECHNIQUES.update(WHITESPACE_TECHNIQUES)
ALL_TECHNIQUES.update(COMMENT_TECHNIQUES)
ALL_TECHNIQUES.update(SPECIAL_TECHNIQUES)
ALL_TECHNIQUES.update(SPLITTING_TECHNIQUES)


# Predefined chains for common WAFs
WAF_CHAINS = {
    'cloudflare': [
        ['double_url_encode', 'random_case'],
        ['unicode_escape', 'space_to_comment'],
        ['html_entity_hex', 'mysql_version_comment'],
    ],
    'akamai': [
        ['triple_url_encode', 'null_byte_inject'],
        ['overlong_utf8', 'space_to_tab'],
    ],
    'imperva': [
        ['double_url_encode', 'sql_inline_comment'],
        ['url_encode', 'random_case', 'dash_comment_end'],
    ],
    'aws_waf': [
        ['random_case', 'space_to_multiple'],
        ['url_encode', 'alternate_case'],
    ],
    'modsecurity': [
        ['unicode_escape', 'sql_inline_comment'],
        ['double_url_encode', 'null_byte_end'],
    ],
    'generic': [
        ['url_encode'],
        ['double_url_encode'],
        ['random_case'],
        ['sql_inline_comment'],
        ['space_to_comment'],
    ],
}


class TechniqueChainer:
    """
    Chain multiple mutation techniques together.
    
    Usage:
        chainer = TechniqueChainer()
        
        # Single chain
        result = chainer.chain(payload, ['url_encode', 'random_case'])
        
        # Multiple variations
        results = chainer.generate_variations(payload, depth=3, max_results=100)
        
        # WAF-specific
        results = chainer.generate_for_waf(payload, 'cloudflare')
    """
    
    def __init__(self):
        self.techniques = ALL_TECHNIQUES
        self.waf_chains = WAF_CHAINS
    
    def chain(self, payload: str, technique_names: List[str]) -> str:
        """Apply techniques in sequence."""
        result = payload
        for name in technique_names:
            if name in self.techniques:
                try:
                    result = self.techniques[name](result)
                except Exception as e:
                    logger.debug(f"Technique {name} failed: {e}")
        return result
    
    def generate_variations(
        self, 
        payload: str, 
        depth: int = 2,
        max_results: int = 50
    ) -> List[str]:
        """
        Generate multiple variations by combining techniques.
        
        Args:
            payload: Original payload
            depth: Max chain depth (1-4)
            max_results: Maximum variations to return
        """
        results: Set[str] = {payload}
        
        # Depth 1: Single techniques
        for name, func in self.techniques.items():
            if len(results) >= max_results:
                break
            try:
                modified = func(payload)
                if modified != payload:
                    results.add(modified)
            except Exception as e:  # noqa: BLE001
                pass  # Logged above or intentional skip
        
        if depth < 2:
            return list(results)[:max_results]
        
        # Depth 2: Two techniques combined
        technique_list = list(self.techniques.keys())
        for t1 in technique_list[:15]:  # Limit for performance
            for t2 in technique_list[:15]:
                if t1 != t2 and len(results) < max_results:
                    try:
                        chained = self.chain(payload, [t1, t2])
                        if chained != payload:
                            results.add(chained)
                    except Exception as e:  # noqa: BLE001
                        pass  # Logged above or intentional skip
        
        if depth < 3:
            return list(results)[:max_results]
        
        # Depth 3+: Three techniques
        for t1 in technique_list[:10]:
            for t2 in technique_list[:10]:
                for t3 in technique_list[:10]:
                    if len(set([t1, t2, t3])) == 3 and len(results) < max_results:
                        try:
                            chained = self.chain(payload, [t1, t2, t3])
                            if chained != payload:
                                results.add(chained)
                        except Exception as e:  # noqa: BLE001
                            pass  # Logged above or intentional skip
        
        return list(results)[:max_results]
    
    def generate_for_waf(
        self, 
        payload: str, 
        waf_type: str,
        max_results: int = 30
    ) -> List[str]:
        """Generate variations optimized for specific WAF."""
        results: Set[str] = {payload}
        
        chains = self.waf_chains.get(waf_type.lower(), self.waf_chains['generic'])
        
        for chain in chains:
            try:
                modified = self.chain(payload, chain)
                results.add(modified)
            except Exception as e:  # noqa: BLE001
                pass  # Logged above or intentional skip
        
        # Add generic variations too
        generic_results = self.generate_variations(payload, depth=2, max_results=max_results - len(results))
        results.update(generic_results)
        
        return list(results)[:max_results]
    
    def random_chain(self, payload: str, length: int = 2) -> str:
        """Apply random techniques."""
        techniques = random.sample(list(self.techniques.keys()), min(length, len(self.techniques)))
        return self.chain(payload, techniques)


# Singleton
_chainer: Optional[TechniqueChainer] = None


def get_chainer() -> TechniqueChainer:
    global _chainer
    if _chainer is None:
        _chainer = TechniqueChainer()
    return _chainer


__all__ = ['ALL_TECHNIQUES', 'WAF_CHAINS', 'TechniqueChainer', 'get_chainer']
