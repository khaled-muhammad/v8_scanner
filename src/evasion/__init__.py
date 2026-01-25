"""
Evasion Pipeline System - Package Init

Exports all evasion components for easy import.

Usage:
    from src.evasion import EvasionPipeline
    
    pipeline = EvasionPipeline(client)
    await pipeline.initialize()
    
    result = await pipeline.execute_scan(
        url="https://example.com",
        payload="' OR 1=1 --",
        vuln_type="sqli"
    )

Author: V-8 Security Research Team
"""

# Week 1: Foundation
from .waf_prober import WAFProber, WAFProbeResult
from .ip_rotator import IPRotator, Proxy, ProxySource

# Week 2: Intelligence (Polyglot Engine)
from .polyglot import PolyglotMutationEngine, VulnerabilityType, get_polyglot_engine
# Backward compatibility alias
AIPayloadEngine = PolyglotMutationEngine
AIConfig = None

from .request_fragmenter import RequestFragmenter, FragmentationStrategy

# Week 3: Integration
from .advanced_mutator import StandardPayloadMutator
from .feedback_store import FeedbackStore, get_feedback_store

# Week 3: Integration
from .advanced_mutator import StandardPayloadMutator
from .feedback_store import FeedbackStore, get_feedback_store
from .pipeline import EvasionPipeline, EvasionResult

# Placeholder removal
Orchestrator = None


__all__ = [
    # Foundation
    'WAFProber',
    'WAFProbeResult',
    'IPRotator',
    'Proxy',
    'ProxySource',
    
    # Intelligence
    'PolyglotMutationEngine',
    'get_polyglot_engine',
    'AIPayloadEngine',
    'AIConfig',
    'VulnerabilityType',
    'RequestFragmenter',
    'FragmentationStrategy',
    
    # Standard
    'EvasionPipeline',
    'EvasionResult',
    
    # Integration
    'Orchestrator', # Kept as placeholder
    'StandardPayloadMutator',
    'FeedbackStore',
    'get_feedback_store',
]



__version__ = '3.0.0'
__author__ = 'V-8 Security Research Team'

# Module-level docstring
__doc__ = """
Evasion Pipeline System (Modular Pipeline Architecture)
============================================================

Standard scanner with 8 evasion components, powered by a modular Evasion Pipeline.

1. WAF Prober - Intelligent WAF detection
2. Behavioral Fingerprint - Browser mimicry
3. IP Rotator - Smart proxy rotation
4. Polyglot Payload Engine - Novel payloads
5. Traffic Mimicry - Session simulation
6. Request Fragmenter - Distributed payload delivery
7. Protocol Morpher - Protocol switching
8. RL Optimizer - Strategy selection
9. DJAD Engine - JavaScript challenge bypass
"""


# Factory function for scanner integration
_global_pipeline = None

def get_orchestrator(client, enable_advanced: bool = True):
    """
    Factory function to get pipeline instance for scanner integration.
    
    Args:
        client: httpx.AsyncClient
        enable_advanced: Use Standard Pipeline (default: True)
        
    Returns:
        EvasionPipeline instance
    """
    global _global_pipeline
    
    if _global_pipeline is None or getattr(_global_pipeline, 'client', None) != client:
        _global_pipeline = EvasionPipeline(
            client=client,
            enable_waf_detection=True,
            enable_strategy_selection=enable_advanced,
            enable_payload_transform=enable_advanced
        )
    
    return _global_pipeline


async def initialize_orchestrator(client, enable_advanced: bool = True):
    """
    Initialize and return ready-to-use pipeline.
    
    Args:
        client: httpx.AsyncClient
        enable_advanced: Use Standard Pipeline (default: True)
        
    Returns:
        Initialized EvasionPipeline
    """
    pipeline = get_orchestrator(client, enable_advanced)
    await pipeline.initialize()
    return pipeline

