from tools.session_harvester.cli import apply_overrides
from tools.session_harvester.config import SessionHarvesterConfig


def test_apply_overrides_updates_simple_and_nested_fields():
    config = SessionHarvesterConfig()

    overrides = [
        "target_url=https://example.com",
        "user_agent=Custom-UA",
        "login.username=user_1",
        "login.two_factor.mode=prompt",
        'login.extra_fields={"organization": "pentest"}',
        "custom_headers.Authorization=Bearer token",
        'headers_exclude=["authorization", "cookie"]',
        "referer=",
    ]

    apply_overrides(config, overrides)

    assert config.target_url == "https://example.com"
    assert config.user_agent == "Custom-UA"
    assert config.login.username == "user_1"
    assert config.login.two_factor.mode == "prompt"
    assert config.login.extra_fields == {"organization": "pentest"}
    assert config.custom_headers["Authorization"] == "Bearer token"
    assert config.headers_exclude == ["authorization", "cookie"]
    # sanitize should have restored referer to target_url when empty string provided
    assert config.referer == "https://example.com"
