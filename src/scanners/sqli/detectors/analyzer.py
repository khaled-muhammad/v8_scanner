"""
SQLi Response Analyzer.
"""
import hashlib
import logging
from typing import Dict, Any, Optional
import httpx
from src.utils.http_utils import get_headers

logger = logging.getLogger(__name__)

class ResponseAnalyzer:
    """Analyzer for HTTP responses to detect changes and signatures."""

    def __init__(self, client: httpx.AsyncClient, session_manager: Any = None):
        self.client = client
        self.session_manager = session_manager
        self._baselines: Dict[str, Dict[str, Any]] = {}

    async def get_baseline(
        self, url: str, param: str, method: str, json_mode: bool
    ) -> Dict[str, Any]:
        """Get or create baseline response for comparison."""
        cache_key = f"{url}:{param}:{method}:{json_mode}"

        if cache_key in self._baselines:
            return self._baselines[cache_key]

        headers = get_headers(session_manager=self.session_manager, deterministic=True)
        params = {param: "1"} if method == "GET" and not json_mode else None
        data = {param: "1"} if method == "POST" and not json_mode else None
        json_data = {param: "1"} if json_mode else None

        try:
            if method == "GET":
                response = await self.client.get(url, params=params, headers=headers)
            else:
                response = await self.client.post(
                    url,
                    params=None if json_mode else params,
                    data=data,
                    json=json_data,
                    headers=headers,
                )

            baseline = {
                "response": response,
                "status": response.status_code,
                "len": len(response.text),
                "body_hash": hashlib.md5(response.text.encode()).hexdigest(),
                "headers": dict(response.headers),
            }
            self._baselines[cache_key] = baseline
            return baseline

        except Exception as e:
            logger.error(f"Error creating baseline: {e}")
            # Valid dummy
            return {
                "response": None,
                "status": 200,
                "len": 0,
                "body_hash": "",
                "headers": {},
            }

    @staticmethod
    def get_response_signature(response) -> Dict[str, Any]:
        """Generate a signature of response characteristics."""
        if not response:
            return {"status": 0, "len": 0, "hash": "", "headers": {}}

        return {
            "status": response.status_code,
            "len": len(response.text),
            "hash": hashlib.md5(response.text.encode()).hexdigest(),
            "headers": {k.lower(): v for k, v in response.headers.items()},
        }

    @staticmethod
    def compare_signatures(sig1: Dict[str, Any], sig2: Dict[str, Any]) -> float:
        """Compare two response signatures and return difference score (0.0-1.0)."""
        if not sig1 or not sig2:
            return 1.0

        differences = []

        # Status
        if sig1["status"] != sig2["status"]:
            differences.append(0.3)

        # Length
        if sig1["len"] > 0 or sig2["len"] > 0:
            len_diff = abs(sig1["len"] - sig2["len"]) / max(1, max(sig1["len"], sig2["len"]))
            differences.append(min(0.4, len_diff))

        # Hash
        if sig1["hash"] != sig2["hash"]:
            differences.append(0.2)

        # Headers
        common = set(sig1["headers"].keys()) & set(sig2["headers"].keys())
        if common:
            diff_count = sum(1 for h in common if sig1["headers"][h] != sig2["headers"][h])
            differences.append(min(0.1, diff_count / len(common) * 0.1))

        return sum(differences)
