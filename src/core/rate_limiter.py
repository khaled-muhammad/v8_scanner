"""
V-8 Scanner -  Rate Limiter (Refactored)

Rate Limiter واحد - أقل من 250 سطر.
TokenBucket في token_bucket.py.

Author: V-8 Security Research Team
"""

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Dict, Optional

from src.core.token_bucket import TokenBucket

logger = logging.getLogger(__name__)


@dataclass
class RateLimiterStats:
    """Statistics for rate limiter."""
    total_requests: int = 0
    total_wait_time: float = 0.0
    rate_limits_hit: int = 0
    current_rate: float = 10.0
    
    @property
    def avg_wait_time(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.total_wait_time / self.total_requests


class RateLimiter:
    """
    Adaptive Rate Limiter -  for All Scanners.
    
    Features:
    - Token Bucket for smooth limiting
    - Automatic rate adjustment on 429/5xx
    - Gradual recovery after slowdowns
    - Non-blocking
    """
    
    def __init__(
        self,
        initial_rate: float = 10.0,
        min_rate: float = 1.0,
        max_rate: float = 50.0,
        jitter: float = 0.1,
        recovery_threshold: int = 20,
    ):
        self.initial_rate = max(0.05, float(initial_rate))
        self.min_rate = min(float(min_rate), self.initial_rate)
        self.max_rate = max(float(max_rate), self.initial_rate)
        self.recovery_threshold = recovery_threshold
        
        self._bucket = TokenBucket(rate=initial_rate, jitter=jitter)
        self._stats = RateLimiterStats(current_rate=initial_rate)
        self._success_streak = 0
        self._error_streak = 0
        self._last_rate_limit_time = 0.0
        self._stats_lock = asyncio.Lock()
    
    async def acquire(self) -> float:
        """Acquire permission to make a request."""
        wait_time = await self._bucket.acquire()
        async with self._stats_lock:
            self._stats.total_requests += 1
            self._stats.total_wait_time += wait_time
        return wait_time
    
    async def record_response(self, status_code: int) -> None:
        """Record response and adjust rate if needed."""
        async with self._stats_lock:
            if status_code == 429:
                self._stats.rate_limits_hit += 1
                self._last_rate_limit_time = time.time()
                self._reduce_rate(2.0)
                logger.warning(f"[RateLimiter] 429! Rate: {self._stats.current_rate:.1f}/s")
            
            elif status_code >= 500:
                self._error_streak += 1
                if self._error_streak >= 3:
                    self._reduce_rate(1.5)
                    self._error_streak = 0
            
            elif 200 <= status_code < 300:
                self._success_streak += 1
                self._error_streak = 0
                if self._success_streak >= self.recovery_threshold:
                    self._increase_rate()
                    self._success_streak = 0
    
    def _reduce_rate(self, factor: float) -> None:
        new_rate = max(self.min_rate, self._stats.current_rate / factor)
        if new_rate != self._stats.current_rate:
            self._stats.current_rate = new_rate
            self._bucket.set_rate(new_rate)
    
    @property
    def current_rate(self) -> float:
        return self._stats.current_rate

    def set_rate(self, new_rate: float) -> None:
        """Manually set a new rate limit."""
        self._stats.current_rate = new_rate
        self._bucket.set_rate(new_rate)
        logger.info(f"[RateLimiter] Rate manually set to {new_rate:.1f}/s")

    def _increase_rate(self) -> None:
        if time.time() - self._last_rate_limit_time < 60:
            return
        new_rate = min(self.max_rate, self._stats.current_rate + 1)
        if new_rate != self._stats.current_rate:
            self._stats.current_rate = new_rate
            self._bucket.set_rate(new_rate)
    
    async def __aenter__(self) -> "RateLimiter":
        await self.acquire()
        return self
    
    async def __aexit__(self, *args) -> None:
        pass  # Logged above or intentional skip
    
    def get_stats(self) -> Dict:
        return {
            "current_rate": self._stats.current_rate,
            "total_requests": self._stats.total_requests,
            "rate_limits_hit": self._stats.rate_limits_hit,
        }
    
    def reset(self) -> None:
        self._stats = RateLimiterStats(current_rate=self.initial_rate)
        self._bucket.set_rate(self.initial_rate)
        self._success_streak = 0
        self._error_streak = 0


class DomainRateLimiter:
    """Per-Domain Rate Limiter Registry."""
    
    def __init__(self, default_rate: float = 10.0, **kw):
        self.default_rate = default_rate
        self.limiter_kwargs = kw
        self._limiters: Dict[str, RateLimiter] = {}
        self._lock = asyncio.Lock()
    
    async def get_limiter(self, domain: str) -> RateLimiter:
        async with self._lock:
            if domain not in self._limiters:
                self._limiters[domain] = RateLimiter(
                    initial_rate=self.default_rate, **self.limiter_kwargs
                )
            return self._limiters[domain]
    
    def get_all_stats(self) -> Dict[str, Dict]:
        return {d: l.get_stats() for d, l in self._limiters.items()}


# Global singleton
_global_limiter: Optional[RateLimiter] = None


def get_global_limiter() -> RateLimiter:
    global _global_limiter
    if _global_limiter is None:
        _global_limiter = RateLimiter()
    return _global_limiter


def set_global_limiter(limiter: RateLimiter) -> None:
    global _global_limiter
    _global_limiter = limiter


__all__ = [
    "RateLimiter",
    "DomainRateLimiter",
    "RateLimiterStats",
    "get_global_limiter",
    "set_global_limiter",
]
