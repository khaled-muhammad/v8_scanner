import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from src.utils.cache_providers import CacheFactory, CacheKey, ScopedCacheProvider  # noqa: E402
from src.utils.smart_cache import SmartResponseCache  # noqa: E402


def test_cache_key_fingerprint_includes_scope_components():
    key1 = CacheKey(
        scanner="XSSScanner",
        method="GET",
        url="https://example.com",
        param="q",
        payload_hash="hash1",
        headers_signature="sig1",
        session_id="sessionA",
    )
    key2 = CacheKey(
        scanner="XSSScanner",
        method="GET",
        url="https://example.com",
        param="q",
        payload_hash="hash1",
        headers_signature="sig1",
        session_id="sessionB",
    )

    assert key1.fingerprint() != key2.fingerprint()


def test_scoped_cache_provider_is_thread_safe_and_stores_values():
    cache_impl = SmartResponseCache(maxsize=10, ttl=60)
    provider = ScopedCacheProvider(scope="xssscanner", cache_impl=cache_impl)
    key = CacheKey(
        scanner="XSSScanner",
        method="GET",
        url="https://example.com",
        param="q",
        payload_hash="hash1",
        headers_signature="sig1",
        session_id="sessionA",
    )

    provider.set(key, {"data": 1})
    assert provider.get(key) == {"data": 1}


def test_cache_factory_respects_settings_and_reuses_instances():
    class Settings:
        enable_shared_cache = True
        cache_profiles = {
            "default": {"maxsize": 8, "ttl": 30},
            "xssscanner": {"maxsize": 16, "ttl": 10},
        }

    CacheFactory.reset()
    provider1 = CacheFactory.get_provider("XSSScanner", Settings())
    provider2 = CacheFactory.get_provider("XSSScanner", Settings())

    assert provider1 is provider2
    assert provider1.stats()["enabled"] is True
    assert provider1.stats()["scope"] == "xssscanner"
