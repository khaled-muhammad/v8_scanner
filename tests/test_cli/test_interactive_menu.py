"""Tests for the interactive CLI helper functions.

These tests focus on the non-interactive helpers (_sanitize_settings_payload,
_apply_settings_from_payload) to ensure secrets are stripped and payloads
applied correctly.
"""
from __future__ import annotations

from types import SimpleNamespace

from src.cli.interactive_menu import _apply_settings_from_payload, _sanitize_settings_payload


class DummySettings(SimpleNamespace):
    """Lightweight settings substitute for unit testing."""

    def model_dump(self, mode: str = "json"):
        return dict(self.__dict__)


def test_sanitize_settings_payload_strips_secrets():
    settings = DummySettings(
        auth_config={
            "enabled": True,
            "username": "alice",
            "password": "secret",
            "api_key": "XYZ",
        },
        captcha_config={"enabled": True, "api_key": "ABC"},
        other_field="value",
    )

    payload = _sanitize_settings_payload(settings)

    assert payload["auth_config"]["password"] == ""
    assert payload["auth_config"]["api_key"] == ""
    assert payload["captcha_config"]["api_key"] == ""
    assert payload["other_field"] == "value"


def test_apply_settings_from_payload_updates_fields():
    settings = DummySettings(target="old", profile="quick")
    payload = {"target": "https://example.com", "profile": "full"}

    _apply_settings_from_payload(settings, payload)

    assert settings.target == "https://example.com"
    assert settings.profile == "full"
