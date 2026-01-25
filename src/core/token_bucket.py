"""
Token Bucket Algorithm - Extracted from rate_limiter.
"""

import asyncio
import random
import time


class TokenBucket:
    """
    Token Bucket Algorithm - Industry Standard Rate Limiting.
    
    Tokens are added at a fixed rate. Each request consumes one token.
    """
    
    def __init__(
        self,
        rate: float = 10.0,
        capacity: int = None,
        jitter: float = 0.1,
    ):
        self.rate = rate
        self.capacity = capacity or int(rate * 2)
        self.jitter = jitter
        
        self.tokens = float(self.capacity)
        self.last_refill = time.monotonic()
        self._lock = asyncio.Lock()
    
    async def acquire(self, tokens: int = 1) -> float:
        """Acquire tokens, waiting if necessary."""
        waited = 0.0
        
        while True:
            async with self._lock:
                self._refill()
                
                if self.tokens >= tokens:
                    self.tokens -= tokens
                    if self.jitter > 0 and waited == 0:
                        jitter_wait = random.uniform(0, self.jitter / self.rate)
                        if jitter_wait > 0.001:
                            await asyncio.sleep(jitter_wait)
                            waited += jitter_wait
                    return waited
                
                tokens_needed = tokens - self.tokens
                wait_time = tokens_needed / self.rate
                
                if self.jitter > 0:
                    jitter_amount = wait_time * self.jitter * random.uniform(-1, 1)
                    wait_time = max(0.001, wait_time + jitter_amount)
            
            await asyncio.sleep(wait_time)
            waited += wait_time
    
    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last_refill = now
    
    def set_rate(self, new_rate: float) -> None:
        self.rate = max(0.1, new_rate)


__all__ = ["TokenBucket"]
