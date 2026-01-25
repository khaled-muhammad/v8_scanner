
import asyncio
import random
import time
from dataclasses import dataclass
from typing import Optional

@dataclass
class RateLimitConfig:
    min_delay: float = 0.5
    max_delay: float = 1.0
    jitter: bool = True

class SmartRateLimiter:
    """
    Intelligent rate limiter that adjusts delays based on configuration.
    Supports async context manager usage.
    """
    def __init__(self, config: Optional[RateLimitConfig] = None):
        self.config = config or RateLimitConfig()
        self._last_request_time = 0.0

    async def __aenter__(self):
        """Wait for rate limit before entering context."""
        await self.acquire()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        pass

    async def acquire(self):
        """Wait if necessary to respect rate limits."""
        now = time.time()
        elapsed = now - self._last_request_time
        
        delay = self.config.min_delay
        if self.config.jitter:
            delay += random.uniform(0, self.config.max_delay - self.config.min_delay)
            
        if elapsed < delay:
            wait_time = delay - elapsed
            await asyncio.sleep(wait_time)
            
        self._last_request_time = time.time()
