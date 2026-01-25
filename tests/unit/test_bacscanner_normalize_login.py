import os
import sys

import pytest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))


def test_bacscanner_normalize_login_preserves_absolute_url():
    try:
        from src.core.bac_scanner import BACScanner
    except Exception:
        pytest.skip("Dependencies missing; skipping BACScanner test")

    class DummyClient:
        pass

    scanner = BACScanner(
        "http://app.example.com", {}, DummyClient(), slack_webhook=None
    )
    login = {"url": "https://auth.other.com/login", "headers": {"X-Role": "admin"}}
    normalized = scanner._normalize_login(login, "admin", {"X-Def": "1"})
    assert normalized["url"] == "https://auth.other.com/login"
