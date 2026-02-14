"""Cache provider abstractions for scanner response caching."""

from __future__ import annotations

import hashlib
import logging
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, Optional

from src.utils.smart_cache import SmartResponseCache

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CacheKey:
    """سياق كامل لمفتاح الكاش يمنع تلوث النتائج عبر الماسحات."""

    scanner: str
    method: str
    url: str
    param: str
    payload_hash: str
    headers_signature: str
    session_id: Optional[str] = None

    def fingerprint(self) -> str:
        parts = [
            self.scanner.lower(),
            self.method.upper(),
            self.url,
            self.param,
            self.payload_hash,
            self.headers_signature or "",
            self.session_id or "",
        ]
        joined = "|".join(parts)
        return hashlib.sha256(joined.encode("utf-8", errors="ignore")).hexdigest()


class ICacheProvider(ABC):
    """واجهة مجردة لمقدمي الكاش."""

    @property
    @abstractmethod
    def enabled(self) -> bool:  # pragma: no cover - interface only
        ...

    @abstractmethod
    def get(self, key: CacheKey) -> Optional[Any]:  # pragma: no cover - interface only
        ...

    @abstractmethod
    def set(
        self, key: CacheKey, value: Any
    ) -> None:  # pragma: no cover - interface only
        ...

    @abstractmethod
    def invalidate(self, key: CacheKey) -> None:  # pragma: no cover - interface only
        ...

    @abstractmethod
    def clear(self) -> None:  # pragma: no cover - interface only
        ...

    @abstractmethod
    def stats(self) -> Dict[str, Any]:  # pragma: no cover - interface only
        ...


class NullCacheProvider(ICacheProvider):
    """مزود كاش معطّل بالكامل."""

    @property
    def enabled(self) -> bool:
        return False

    def get(self, key: CacheKey) -> Optional[Any]:
        return None

    def set(self, key: CacheKey, value: Any) -> None:
        return None

    def invalidate(self, key: CacheKey) -> None:
        return None

    def clear(self) -> None:
        return None

    def stats(self) -> Dict[str, Any]:
        return {"enabled": False}


class ScopedCacheProvider(ICacheProvider):
    """مزود كاش يعتمد على SmartResponseCache مع نطاق محدد للماسح."""

    def __init__(self, scope: str, cache_impl: SmartResponseCache):
        self._scope = scope
        self._cache = cache_impl
        self._lock = threading.Lock()  # Sync lock since get/set/invalidate are sync methods

    @property
    def enabled(self) -> bool:
        return True

    def _materialize_key(self, key: CacheKey) -> str:
        fingerprint = key.fingerprint()
        return f"{self._scope}:{fingerprint}"

    def get(self, key: CacheKey) -> Optional[Any]:
        materialized = self._materialize_key(key)
        with self._lock:
            return self._cache.get_fingerprint(materialized)

    def set(self, key: CacheKey, value: Any) -> None:
        materialized = self._materialize_key(key)
        with self._lock:
            self._cache.set_fingerprint(materialized, value)

    def invalidate(self, key: CacheKey) -> None:
        materialized = self._materialize_key(key)
        with self._lock:
            self._cache.invalidate_fingerprint(materialized)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def stats(self) -> Dict[str, Any]:
        base_stats = self._cache.get_stats()
        base_stats.update({"scope": self._scope, "enabled": True})
        return base_stats


class CacheFactory:
    """مصنع مركزي لاختيار مزود الكاش المناسب لكل ماسح."""

    _providers: Dict[str, ICacheProvider] = {}

    @classmethod
    def get_provider(cls, scanner_name: str, settings) -> ICacheProvider:
        scanner_key = scanner_name.lower()
        if scanner_key in cls._providers:
            return cls._providers[scanner_key]

        enable_shared_cache = bool(getattr(settings, "enable_shared_cache", False))
        if not enable_shared_cache:
            provider: ICacheProvider = NullCacheProvider()
        else:
            profiles = getattr(settings, "cache_profiles", {}) or {}
            scanner_profile = profiles.get(scanner_key, {})
            default_profile = profiles.get("default", {})
            maxsize = scanner_profile.get(
                "maxsize", default_profile.get("maxsize", 512)
            )
            ttl = scanner_profile.get("ttl", default_profile.get("ttl", 120))

            logger.debug(
                "[CacheFactory] Initializing ScopedCacheProvider for %s (maxsize=%s ttl=%ss)",
                scanner_name,
                maxsize,
                ttl,
            )
            cache_impl = SmartResponseCache(maxsize=maxsize, ttl=ttl)
            provider = ScopedCacheProvider(scope=scanner_key, cache_impl=cache_impl)

        cls._providers[scanner_key] = provider
        return provider

    @classmethod
    def reset(cls) -> None:
        cls._providers.clear()
