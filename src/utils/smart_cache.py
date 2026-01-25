import hashlib
import logging
import time
from collections import OrderedDict
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class SmartResponseCache:
    """Smart cache with TTL, size limit, and LRU eviction."""

    def __init__(self, maxsize: int = 10000, ttl: int = 300):
        self.maxsize = maxsize
        self.ttl = ttl  # Time-To-Live in seconds
        self.cache: OrderedDict[str, tuple[Any, float]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def _make_key(self, url: str, param: str, payload: str, method: str) -> str:
        """Generate a unique hash key for the request."""
        data = f"{method}:{url}:{param}:{payload}"
        return hashlib.sha256(data.encode()).hexdigest()

    def get_fingerprint(self, fingerprint: str) -> Optional[Any]:
        """Retrieve value using precomputed fingerprint."""
        if fingerprint in self.cache:
            value, timestamp = self.cache[fingerprint]
            if time.time() - timestamp < self.ttl:
                self.cache.move_to_end(fingerprint)
                self.hits += 1
                return value
            del self.cache[fingerprint]
        self.misses += 1
        return None

    def get(self, url: str, param: str, payload: str, method: str) -> Optional[Any]:
        """Retrieve from the cache while checking TTL."""
        key = self._make_key(url, param, payload, method)

        if key in self.cache:
            value, timestamp = self.cache[key]
            # Check whether the cache entry has expired
            if time.time() - timestamp < self.ttl:
                # Move to the end (LRU)
                self.cache.move_to_end(key)
                self.hits += 1
                return value
            else:
                # Expired entry – remove it
                del self.cache[key]

        self.misses += 1
        return None

    def set_fingerprint(self, fingerprint: str, value: Any) -> None:
        """Store a value using a precomputed fingerprint."""
        if len(self.cache) >= self.maxsize:
            self.cache.popitem(last=False)
        self.cache[fingerprint] = (value, time.time())

    def invalidate_fingerprint(self, fingerprint: str) -> None:
        if fingerprint in self.cache:
            del self.cache[fingerprint]

    def set(self, url: str, param: str, payload: str, method: str, value: Any):
        """Store a value in the cache with LRU eviction."""
        key = self._make_key(url, param, payload, method)

        # Remove the oldest entry once the maximum size is reached
        if len(self.cache) >= self.maxsize:
            self.cache.popitem(last=False)  # FIFO/LRU

        self.cache[key] = (value, time.time())

    def get_stats(self, scope: Optional[str] = None) -> Dict[str, Any]:
        """Return cache statistics for monitoring."""
        total = self.hits + self.misses
        hit_rate = (self.hits / total * 100) if total > 0 else 0
        stats = {
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": f"{hit_rate:.1f}%",
            "size": len(self.cache),
            "max_size": self.maxsize,
        }
        if scope:
            stats["scope"] = scope
        return stats

    def clear(self):
        """Clear the entire cache."""
        self.cache.clear()
        self.hits = 0
        self.misses = 0
