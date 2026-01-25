"""
Request Fragmenter

Distributed payload delivery to evade signature-based WAF detection.
Fragments attack payloads across multiple requests/parameters.

Modules:
- config: Fragmentation configuration
- strategies: Concrete fragmentation strategies
- engine: Main fragmentation engine

Usage:
    from src.evasion.request_fragmenter import RequestFragmenter, FragmentationStrategy
    
    fragmenter = RequestFragmenter(client)
    
    result = await fragmenter.deliver_fragmented(
        url="https://example.com",
        payload="' UNION SELECT 1,2,3--",
        strategy=FragmentationStrategy.PARAMETER_CHAINING
    )
    
    print(f"Delivery status: {result['status']}")

Author: V-8 Security Research Team (Protocol Engineering Division)
"""

from .config import FragmentationConfig, FragmentationResult, FragmentationStrategy
from .engine import RequestFragmenter

__all__ = [
    'RequestFragmenter',
    'FragmentationConfig',
    'FragmentationResult',
    'FragmentationStrategy'
]

__version__ = '1.0.0'
