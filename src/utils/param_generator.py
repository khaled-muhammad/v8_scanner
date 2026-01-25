from __future__ import annotations

import logging
from urllib.parse import urlparse
from typing import List

logger = logging.getLogger(__name__)


COMMON_PARAMS = [
    "id",
    "q",
    "query",
    "search",
    "user",
    "uid",
    "page",
    "token",
    "email",
    "name",
    "ref",
    "next",
    "url",
    "redirect",
    "dest",
    "continue",
]


class ParameterGenerator:
    """Heuristic parameter generator for links without query strings."""

    @classmethod
    def generate_params(cls, url: str, settings) -> List[str]:
        parsed = urlparse(url)
        path = (parsed.path or "/").lower()

        params: List[str] = []

        # Path-based heuristics
        if any(k in path for k in ("search", "find", "query")):
            params.append("q")
        if any(k in path for k in ("user", "account", "profile")):
            params.extend(["id", "user"])
        if any(k in path for k in ("page", "list", "items")):
            params.append("page")
        if any(k in path for k in ("login", "signin")):
            params.extend(["username", "password"])  # may be form-only
        if any(k in path for k in ("redirect", "return", "next")):
            params.extend(["redirect", "next", "url"])

        # Include configured param keys
        try:
            configured = getattr(settings, "param_keys", []) or []
            for k in configured:
                if k not in params:
                    params.append(k)
        except Exception:
            pass  # Logged above or intentional skip

        # Fallback to common params
        if not params:
            params = list(COMMON_PARAMS)

        logger.debug("[ParamGen] Generated params for %s => %s", url, params[:5])
        return params
