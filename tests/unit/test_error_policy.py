import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest

from src.utils.error_policy import ErrorPolicy, ErrorPolicyConfig  # noqa: E402


def test_error_policy_from_settings_scanner_override():
    class Settings:
        error_policy = {
            "default": {"max_attempts": 2, "retry_statuses": [500]},
            "xssscanner": {
                "max_attempts": 4,
                "retry_statuses": [429, 503],
                "backoff_base": 1.0,
                "backoff_factor": 3,
            },
        }

    policy = ErrorPolicy.from_settings(Settings(), "XSSScanner")

    assert policy.max_attempts == 4
    assert policy.config.retry_statuses == (429, 503)
    assert policy.config.backoff_base == 1.0
    assert policy.config.backoff_factor == 3


def test_error_policy_retry_logic_and_backoff():
    config = ErrorPolicyConfig(
        max_attempts=3, retry_statuses=(500,), fail_fast_statuses=(400,)
    )
    policy = ErrorPolicy(config=config)

    assert policy.should_retry(1, status_code=500) is True
    assert policy.should_retry(1, status_code=400) is False
    assert policy.should_retry(1, status_code=200) is False

    # Exception triggers retry until attempts exhausted
    assert policy.should_retry(1, exception=RuntimeError("boom")) is True
    assert policy.should_retry(3, exception=RuntimeError("boom")) is False

    delays = [policy.backoff(attempt) for attempt in range(1, 4)]
    assert delays[0] == pytest.approx(config.backoff_base)
    assert delays[1] == pytest.approx(config.backoff_base * config.backoff_factor)
    assert delays[2] <= config.max_backoff
