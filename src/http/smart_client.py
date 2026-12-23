"""
Smart HTTP Client - Intelligent request handling with feedback integration.

Wraps the base Client to provide:
- Automatic response classification
- WAF block detection and adaptation
- Feedback loop for learning
- Smart retry with technique switching

Author: V-8 Security Research Team
"""

import asyncio
import logging
import time
from typing import Any, Dict, Optional

from src.http.client import Client
from src.http.response import Response
from src.core.config import ScannerConfig
from src.core.response_classifier import (
    ResponseClassifier,
    ResponseType,
    ClassifiedResponse,
    get_response_classifier
)
from src.evasion.feedback_store import (
    FeedbackStore,
    EvasionResult,
    get_feedback_store
)

logger = logging.getLogger(__name__)


class SmartClient:
    """
    Smart HTTP Client with intelligent feedback integration.
    
    Features:
    - Classifies every response (success/waf_block/rate_limit)
    - Records failed techniques to feedback store
    - Adapts request strategy based on WAF blocks
    - Implements smart backoff for rate limiting
    
    Usage:
        async with SmartClient(config) as client:
            response = await client.get(url, vuln_type="sqli")
            # Client automatically handles blocks and learns
    """
    
    def __init__(
        self,
        config: Optional[ScannerConfig] = None,
        max_blocks_before_adapt: int = 3,
        rate_limiter: Any = None,
        transport: Any = None,
    ):
        self.config = config or ScannerConfig()
        self._rate_limiter = rate_limiter
        self._transport = transport
        self._base_client: Optional[Client] = None
        self._classifier = get_response_classifier()
        self._feedback_store = get_feedback_store()
        
        # Tracking
        self._block_count: Dict[str, int] = {}  # Per-URL block count
        self._max_blocks = max_blocks_before_adapt
        self._current_waf: Optional[str] = None
        self._current_technique: str = "default"
        
        # Stats
        self.total_requests = 0
        self.waf_blocks = 0
        self.rate_limits = 0
        self.successful = 0
        
        # Persistent cookies (set by auto-auth, sent with every request)
        self._persistent_cookies: Dict[str, str] = {}
        
        # Intelligent technique rotation
        self._technique_scores: Dict[str, Dict[str, float]] = {}  # {waf: {technique: score}}
        self._encoding_chain_gen = None
        try:
            from src.evasion.encoding_chains import EncodingChainGenerator
            self._encoding_chain_gen = EncodingChainGenerator()
        except ImportError:
            pass
    
    async def __aenter__(self) -> "SmartClient":
        self._base_client = Client(
            self.config,
            rate_limiter=self._rate_limiter,
            transport=self._transport,
        )
        await self._base_client.__aenter__()
        logger.info("[SmartClient] Initialized with feedback integration")
        return self
    
    async def __aexit__(self, *args) -> None:
        if self._base_client:
            await self._base_client.__aexit__(*args)
        logger.info(f"[SmartClient] Stats: {self.total_requests} total, {self.waf_blocks} blocks, {self.successful} success")

    async def close(self) -> None:
        """Close the client and cleanup resources."""
        await self.__aexit__(None, None, None)
    
    async def request(
        self,
        method: str,
        url: str,
        *,
        vuln_type: str = "generic",
        technique: str = "default",
        **kwargs
    ) -> Response:
        """
        Execute request with smart classification and learning.
        
        Args:
            method: HTTP method
            url: Target URL
            vuln_type: Vulnerability type for context
            technique: Evasion technique used (for feedback)
            **kwargs: Additional request arguments
            
        Returns:
            Response object
        """
        self.total_requests += 1
        self._current_technique = technique
        
        # Inject persistent cookies safely without mutating caller headers or losing auth_cookie
        if self._persistent_cookies:
            orig_headers = kwargs.get('headers') or {}
            headers = dict(orig_headers)
            cookie_key = next((k for k in headers if k.lower() == 'cookie'), 'Cookie')
            existing = headers.get(cookie_key, '')
            if not existing and self._base_client and self._base_client._client:
                existing = self._base_client._client.headers.get('cookie', '')
            cookie_str = '; '.join(f'{k}={v}' for k, v in self._persistent_cookies.items())
            if existing:
                # Avoid duplicating identical cookie entries
                headers[cookie_key] = f"{existing}; {cookie_str}"
            else:
                headers[cookie_key] = cookie_str
            kwargs['headers'] = headers
        
        # Execute request
        response = await self._base_client.request(method, url, vuln_type=vuln_type, **kwargs)
        
        # Classify response
        error_msg = response.text if response.status_code == 0 else None
        classification = self._classifier.classify(
            status_code=response.status_code,
            body=response.text[:10000] if response.text else "",
            headers=dict(response.headers) if response.headers else {},
            error=error_msg,
        )
        
        # Replay once after waiting on HTTP 429 rate limit
        if classification.response_type == ResponseType.RATE_LIMIT:
            self.rate_limits += 1
            delay = min(float(classification.retry_after or 1.0), 30.0)
            logger.warning(f"[SmartClient] Rate limited (429), waiting {delay}s and replaying once")
            await asyncio.sleep(delay)
            response = await self._base_client.request(method, url, vuln_type=vuln_type, **kwargs)
            error_msg = response.text if response.status_code == 0 else None
            classification = self._classifier.classify(
                status_code=response.status_code,
                body=response.text[:10000] if response.text else "",
                headers=dict(response.headers) if response.headers else {},
                error=error_msg,
            )
            if classification.response_type == ResponseType.RATE_LIMIT:
                # Do not sleep a second time in _handle_classification
                response.classification = classification
                return response
        
        # Handle based on classification
        await self._handle_classification(url, response, classification, vuln_type, technique)
        
        # Attach classification to response for scanner use
        response.classification = classification
        
        return response
    
    async def _handle_classification(
        self,
        url: str,
        response: Response,
        classification: ClassifiedResponse,
        vuln_type: str,
        technique: str
    ) -> None:
        """Handle response based on classification."""
        
        if classification.response_type == ResponseType.SUCCESS:
            self.successful += 1
            # Record successful technique
            if self._current_waf:
                self._feedback_store.record(EvasionResult(
                    waf_type=self._current_waf,
                    technique=technique,
                    payload="",
                    success=True,
                    response_code=response.status_code
                ))
                self.record_technique_result(self._current_waf, technique, True)
        
        elif classification.response_type == ResponseType.WAF_BLOCK:
            self.waf_blocks += 1
            waf = classification.waf_vendor or "unknown"
            self._current_waf = waf
            
            # Track blocks per URL
            self._block_count[url] = self._block_count.get(url, 0) + 1
            
            # Record failed technique
            self._feedback_store.record(EvasionResult(
                waf_type=waf,
                technique=technique,
                payload="",
                success=False,
                response_code=response.status_code
            ))
            self.record_technique_result(waf, technique, False)
            
            logger.warning(f"[SmartClient] WAF Block ({waf}): {classification.reason}")
            
            # Signal to caller that adaptation is needed
            if self._block_count[url] >= self._max_blocks:
                logger.info(f"[SmartClient] {self._max_blocks} blocks reached, signaling adaptation needed")
        
        elif classification.response_type == ResponseType.RATE_LIMIT:
            self.rate_limits += 1
            delay = classification.retry_after or 5.0
            logger.warning(f"[SmartClient] Rate limited, waiting {delay}s")
            await asyncio.sleep(delay)
        
        elif classification.response_type in (ResponseType.TIMEOUT, ResponseType.CONNECTION_ERROR):
            logger.debug(f"[SmartClient] Network issue: {classification.reason}")
    
    def should_adapt(self, url: str) -> bool:
        """Check if we should adapt strategy for this URL."""
        return self._block_count.get(url, 0) >= self._max_blocks
    
    def get_best_techniques(self) -> list:
        """Get best techniques based on current WAF."""
        if not self._current_waf:
            return []
        return self._feedback_store.get_best_techniques(self._current_waf)

    def get_best_encoding_chain(self, vuln_type: str = "generic"):
        """Get the best encoding chain for the current WAF and vuln type."""
        if not self._encoding_chain_gen:
            return None
        waf = self._current_waf or "generic"
        chains = self._encoding_chain_gen.get_chains(waf, vuln_type, count=1)
        return chains[0] if chains else None
    
    def get_detected_waf(self) -> Optional[str]:
        """Get detected WAF type."""
        return self._current_waf
    
    def reset_blocks(self, url: str) -> None:
        """Reset block count for URL after adaptation."""
        self._block_count[url] = 0

    def record_technique_result(self, waf: str, technique: str, success: bool) -> None:
        """Record technique success/failure for intelligent rotation."""
        if waf not in self._technique_scores:
            self._technique_scores[waf] = {}
        scores = self._technique_scores[waf]
        current = scores.get(technique, 0.5)
        # Exponential moving average
        if success:
            scores[technique] = current * 0.7 + 0.3 * 1.0
            if self._encoding_chain_gen:
                self._encoding_chain_gen.record_success(waf, [technique])
        else:
            scores[technique] = current * 0.7 + 0.3 * 0.0
            if self._encoding_chain_gen:
                self._encoding_chain_gen.record_failure(waf, [technique])

    def get_technique_ranking(self) -> Dict[str, float]:
        """Get ranked techniques for current WAF."""
        waf = self._current_waf or "generic"
        scores = self._technique_scores.get(waf, {})
        return dict(sorted(scores.items(), key=lambda x: x[1], reverse=True))
    
    # ── Persistent cookie management (for auto-auth) ──
    
    def set_cookie(self, name: str, value: str) -> None:
        """Set a persistent cookie that will be sent with every request."""
        self._persistent_cookies[name] = value
        logger.info(f"[SmartClient] Persistent cookie set: {name}=***")
    
    def get_cookies(self) -> Dict[str, str]:
        """Get all persistent cookies."""
        return dict(self._persistent_cookies)

    def has_auth(self) -> bool:
        """Check if we have any authentication cookies."""
        return bool(self._persistent_cookies)
    
    # Convenience methods
    async def get(self, url: str, **kw) -> Response:
        return await self.request("GET", url, **kw)
    
    async def post(self, url: str, **kw) -> Response:
        return await self.request("POST", url, **kw)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get client statistics."""
        success_rate = self.successful / max(self.total_requests, 1)
        return {
            "total_requests": self.total_requests,
            "successful": self.successful,
            "waf_blocks": self.waf_blocks,
            "rate_limits": self.rate_limits,
            "success_rate": success_rate,
            "detected_waf": self._current_waf,
            "technique_ranking": self.get_technique_ranking(),
            "feedback_summary": self._feedback_store.get_stats_summary(),
        }


async def create_smart_client(config: Optional[ScannerConfig] = None) -> SmartClient:
    """Create and initialize smart client."""
    client = SmartClient(config)
    await client.__aenter__()
    return client


__all__ = ['SmartClient', 'create_smart_client']
