import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from src.utils.http_utils import get_headers


class DummySession:
    def __init__(self, headers):
        self.headers = headers


def test_headers_deterministic_with_seed_and_merge():
    sess = DummySession({"Authorization": "Bearer ABC", "User-Agent": "Preset-UA"})
    h1 = get_headers(
        session_manager=sess, extra={"X-Test": "1"}, deterministic=True, seed=123
    )
    h2 = get_headers(
        session_manager=sess, extra={"X-Test": "1"}, deterministic=True, seed=123
    )
    assert h1 == h2
    assert h1["Authorization"] == "Bearer ABC"
    assert h1["User-Agent"] == "Preset-UA"
    assert h1.get("X-Test") == "1"


def test_headers_deterministic_seed_controls_user_agent_when_no_session_ua():
    sess = DummySession({"Authorization": "Bearer ABC"})
    h1 = get_headers(session_manager=sess, deterministic=True, seed=42)
    h2 = get_headers(session_manager=sess, deterministic=True, seed=42)
    assert h1["User-Agent"] == h2["User-Agent"]
