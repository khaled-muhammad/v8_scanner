"""Error handling policies for scanner HTTP operations."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class ErrorPolicyConfig:
    max_attempts: int = 3
    backoff_base: float = 0.5
    backoff_factor: float = 2.0
    max_backoff: float = 5.0
    retry_statuses: Tuple[int, ...] = field(
        default_factory=lambda: (500, 502, 503, 504)
    )
    fail_fast_statuses: Tuple[int, ...] = field(
        default_factory=lambda: (400, 401, 403, 404)
    )


class ErrorPolicy:
    """Configurable retry/backoff policy."""

    def __init__(self, config: ErrorPolicyConfig) -> None:
        self.config = config

    @property
    def max_attempts(self) -> int:
        return max(1, self.config.max_attempts)

    def should_retry(
        self,
        attempt: int,
        *,
        status_code: Optional[int] = None,
        exception: Optional[Exception] = None,
    ) -> bool:
        if attempt >= self.max_attempts:
            return False

        if status_code is not None:
            if status_code in self.config.fail_fast_statuses:
                return False
            return status_code in self.config.retry_statuses

        if exception is not None:
            return True

        return False

    def backoff(self, attempt: int) -> float:
        exponent = max(0, attempt - 1)
        delay = self.config.backoff_base * (self.config.backoff_factor**exponent)
        return min(self.config.max_backoff, delay)

    @classmethod
    def from_settings(cls, settings, scanner_name: str) -> "ErrorPolicy":
        policies = getattr(settings, "error_policy", {}) or {}
        default_policy = policies.get("default", {})
        scanner_policy = policies.get(scanner_name.lower(), {})

        def _resolve(key: str, fallback):
            return scanner_policy.get(key, default_policy.get(key, fallback))

        def _parse_int(value, fallback) -> int:
            try:
                return int(value)
            except Exception:
                return fallback

        def _parse_float(value, fallback) -> float:
            try:
                return float(value)
            except Exception:
                return fallback

        def _parse_statuses(value, fallback: Tuple[int, ...]) -> Tuple[int, ...]:
            if isinstance(value, Iterable):
                result = []
                for item in value:
                    try:
                        result.append(int(item))
                    except Exception:
                        continue
                if result:
                    return tuple(result)
            return fallback

        config = ErrorPolicyConfig(
            max_attempts=_parse_int(_resolve("max_attempts", 3), 3),
            backoff_base=_parse_float(_resolve("backoff_base", 0.5), 0.5),
            backoff_factor=_parse_float(_resolve("backoff_factor", 2.0), 2.0),
            max_backoff=_parse_float(_resolve("max_backoff", 5.0), 5.0),
            retry_statuses=_parse_statuses(
                _resolve("retry_statuses", (500, 502, 503, 504)), (500, 502, 503, 504)
            ),
            fail_fast_statuses=_parse_statuses(
                _resolve("fail_fast_statuses", (400, 401, 403, 404)),
                (400, 401, 403, 404),
            ),
        )

        return cls(config=config)
