"""
Request Fragmenter - Fragmentation Strategies Module

Concrete implementations of different fragmentation strategies.

Author: V-8 Security Research Team
"""

import logging
import base64
import random
from typing import List, Dict
from abc import ABC, abstractmethod

from .config import FragmentationConfig, FragmentationResult

logger = logging.getLogger(__name__)


class BaseFragmentationStrategy(ABC):
    """Base class for fragmentation strategies."""
    
    def __init__(self, config: FragmentationConfig):
        self.config = config
    
    @abstractmethod
    def fragment(self, payload: str) -> FragmentationResult:
        """Fragment payload according to strategy."""
        pass
    
    def _split_payload(self, payload: str) -> List[str]:
        """Split payload into fragments."""
        fragments = []
        chunk_size = self.config.fragment_size
        
        for i in range(0, len(payload), chunk_size):
            fragment = payload[i:i + chunk_size]
            
            # Encode if requested
            if self.config.use_encoding:
                fragment = base64.b64encode(fragment.encode()).decode()
            
            fragments.append(fragment)
        
        # Limit to max_fragments
        if len(fragments) > self.config.max_fragments:
            fragments = fragments[:self.config.max_fragments]
            logger.warning(f"[Fragmenter] Payload truncated to {self.config.max_fragments} fragments")
        
        return fragments


class ParameterChainingStrategy(BaseFragmentationStrategy):
    """
    Parameter Chaining Strategy.
    
    Splits payload across multiple GET/POST parameters:
    ?id=1&a='&b=OR&c=1&d==&e=1--
    Backend concatenates: "1' OR 1=1--"
    """
    
    def fragment(self, payload: str) -> FragmentationResult:
        fragments = self._split_payload(payload)
        
        # Generate parameter names
        param_names = [f"p{i}" for i in range(len(fragments))]
        
        metadata = {
            'strategy': 'parameter_chaining',
            'param_names': param_names,
            'encoding': 'base64' if self.config.use_encoding else 'none',
            'reconstruction': 'concatenate'
        }
        
        reconstruction_code = f"""
# Server-side reconstruction (Python example)
parts = [{', '.join([f"request.GET.get('{p}')" for p in param_names])}]
payload = ''.join(parts)
if {self.config.use_encoding}:
    payload = base64.b64decode(payload).decode()
        """.strip()
        
        return FragmentationResult(
            fragments=fragments,
            metadata=metadata,
            reconstruction_code=reconstruction_code
        )


class CookieBasedStrategy(BaseFragmentationStrategy):
    """
    Cookie-Based Strategy.
    
    Stores payload fragments in cookies:
    Cookie: payload_a=JyBPUiAx; payload_b==MS0t
    Server reconstructs from cookies.
    """
    
    def fragment(self, payload: str) -> FragmentationResult:
        fragments = self._split_payload(payload)
        
        # Generate cookie names
        cookie_names = [f"frag_{chr(97 + i)}" for i in range(len(fragments))]  # frag_a, frag_b, ...
        
        metadata = {
            'strategy': 'cookie_based',
            'cookie_names': cookie_names,
            'encoding': 'base64' if self.config.use_encoding else 'none'
        }
        
        reconstruction_code = f"""
# Server-side reconstruction
cookies = {{{', '.join([f"'{c}': request.cookies.get('{c}')" for c in cookie_names])}}}
payload = ''.join([cookies[k] for k in sorted(cookies.keys())])
if {self.config.use_encoding}:
    payload = base64.b64decode(payload).decode()
        """.strip()
        
        return FragmentationResult(
            fragments=fragments,
            metadata=metadata,
            reconstruction_code=reconstruction_code
        )





class HeaderSmugglingStrategy(BaseFragmentationStrategy):
    """
    Header Smuggling Strategy.
    
    Hides fragments in custom HTTP headers:
    X-Fragment-A: encoded_part1
    X-Fragment-B: encoded_part2
    """
    
    def fragment(self, payload: str) -> FragmentationResult:
        fragments = self._split_payload(payload)
        
        # Generate header names
        header_names = [f"X-Frag-{chr(65 + i)}" for i in range(len(fragments))]  # X-Frag-A, X-Frag-B, ...
        
        metadata = {
            'strategy': 'header_smuggling',
            'header_names': header_names,
            'encoding': 'base64' if self.config.use_encoding else 'none'
        }
        
        reconstruction_code = f"""
# Server-side reconstruction
headers = {{{', '.join([f"'{h}': request.headers.get('{h}')" for h in header_names])}}}
payload = ''.join([headers[k] for k in sorted(headers.keys())])
if {self.config.use_encoding}:
    payload = base64.b64decode(payload).decode()
        """.strip()
        
        return FragmentationResult(
            fragments=fragments,
            metadata=metadata,
            reconstruction_code=reconstruction_code
        )


# Strategy factory
STRATEGY_MAP = {
    'parameter': ParameterChainingStrategy,
    'cookie': CookieBasedStrategy,
    'header': HeaderSmugglingStrategy
}
