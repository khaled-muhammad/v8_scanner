"""
HTTP Response Types.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx


@dataclass
class RequestMetrics:
    """Metrics for a single request."""
    url: str
    method: str
    status_code: int
    elapsed_ms: float
    retries: int = 0
    evasion_used: bool = False
    rate_limit_wait: float = 0.0


@dataclass
class ClientStats:
    """Cumulative client statistics."""
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    total_retries: int = 0
    total_elapsed_ms: float = 0.0
    rate_limit_waits: float = 0.0
    evasion_requests: int = 0
    
    @property
    def success_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.successful_requests / self.total_requests * 100
    
    @property
    def avg_latency_ms(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.total_elapsed_ms / self.total_requests


class Response:
    """
    Normalized response wrapper.
    Works with both httpx.Response and evasion results.
    """
    
    def __init__(
        self,
        status_code: int,
        content: bytes,
        headers: Dict[str, str],
        url: str,
        elapsed: float,
        request_method: str = "GET",
        set_cookies: Optional[List[str]] = None,
    ):
        self.status_code = status_code
        self.content = content
        self.headers = headers
        self.url = url
        self.elapsed = elapsed
        self.request_method = request_method
        self.set_cookies: List[str] = list(set_cookies) if set_cookies is not None else []
        self.classification = None  # Set by SmartClient after response classification

    def __bool__(self) -> bool:
        """Network/error responses (status_code == 0) are falsy."""
        return self.status_code > 0
    
    @property
    def text(self) -> str:
        try:
            return self.content.decode('utf-8')
        except UnicodeDecodeError:
            return self.content.decode('latin-1')
    
    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300
    
    @classmethod
    def from_httpx(cls, response: httpx.Response) -> "Response":
        raw_set_cookies = (
            response.headers.get_list("set-cookie")
            if hasattr(response.headers, "get_list")
            else ([response.headers.get("set-cookie")] if response.headers.get("set-cookie") else [])
        )
        try:
            url_str = str(response.url)
        except RuntimeError:
            url_str = ""
        try:
            elapsed_s = response.elapsed.total_seconds() if response.elapsed else 0.0
        except RuntimeError:
            elapsed_s = 0.0
        try:
            method_str = response.request.method if response.request else "GET"
        except RuntimeError:
            method_str = "GET"
        return cls(
            status_code=response.status_code,
            content=response.content,
            headers=dict(response.headers),
            url=url_str,
            elapsed=elapsed_s,
            request_method=method_str,
            set_cookies=raw_set_cookies,
        )
    
    @classmethod
    def from_evasion(cls, result: Dict, url: str, method: str) -> "Response":
        content = result.get("content", "")
        if isinstance(content, str):
            content = content.encode('utf-8')
        
        return cls(
            status_code=result.get("status_code", 200),
            content=content,
            headers=result.get("response_headers", {}),
            url=url,
            elapsed=result.get("elapsed", 0.0),
            request_method=method,
        )
    
    @classmethod
    def error_response(cls, url: str, method: str, error: str) -> "Response":
        return cls(
            status_code=0,
            content=f"Error: {error}".encode('utf-8'),
            headers={},
            url=url,
            elapsed=0.0,
            request_method=method,
        )
    
    def json(self) -> Any:
        import json
        return json.loads(self.text)
    
    def __repr__(self) -> str:
        return f"<Response [{self.status_code}] {self.url[:50]}>"


__all__ = ["Response", "RequestMetrics", "ClientStats"]
