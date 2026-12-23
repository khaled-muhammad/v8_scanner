"""
Clean pytest fixtures for V-8 Scanner.
Provides deterministic httpx.MockTransport adversarial servers simulating:
- Dynamic Vercel-style 404 pages with changing request IDs (fra1::...)
- 429 rate-limit bursts that recover on replay
- 302 -> /login auth gates & /logout session invalidation traps
- Passive CDN headers (Server: Vercel, CF-Ray) on normal 200 OK responses
"""

import uuid
from typing import Callable, Dict, List, Optional
import httpx
import pytest


class AdversarialMockServer:
    """Deterministic in-memory HTTP server backed by httpx.MockTransport."""

    def __init__(self):
        self.requests: List[httpx.Request] = []
        self.rate_limit_counts: Dict[str, int] = {}
        self.valid_sessions: set[str] = {"valid_session_abc"}
        self.logged_out_sessions: set[str] = set()
        self.db_mutated: bool = False
        self.handler_override: Optional[Callable[[httpx.Request], Optional[httpx.Response]]] = None

    def _is_authenticated(self, request: httpx.Request) -> bool:
        cookie = request.headers.get("cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("session_token="):
                tok = part.split("=", 1)[1]
                if tok in self.valid_sessions and tok not in self.logged_out_sessions:
                    return True
        return False

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)

        if self.handler_override is not None:
            res = self.handler_override(request)
            if res is not None:
                return res

        path = request.url.path

        # 429 burst endpoint (first hit 429, second hit 200)
        if path == "/api/limited":
            count = self.rate_limit_counts.get(path, 0) + 1
            self.rate_limit_counts[path] = count
            if count == 1:
                return httpx.Response(
                    429,
                    headers={"Retry-After": "0.05", "Server": "Vercel"},
                    text="Too Many Requests",
                )
            return httpx.Response(200, json={"ok": True, "attempt": count})

        # Normal landing page with passive CDN headers (must NOT trigger WAF detection)
        if path == "/":
            return httpx.Response(
                200,
                headers={"Server": "Vercel", "CF-Ray": "abc123-FRA", "Content-Type": "text/html"},
                text='<html><body><a href="/login">Login</a><a href="/portal">Portal</a></body></html>',
            )

        # Login endpoint: POST with valid creds returns 302 -> /portal with session_token
        if path == "/login":
            if request.method == "POST":
                body = request.content.decode("utf-8", errors="ignore")
                if "username=patient" in body and "password=pass" in body:
                    return httpx.Response(
                        302,
                        headers={
                            "Location": "/portal",
                            "Set-Cookie": "session_token=valid_session_abc; Path=/; HttpOnly",
                        },
                    )
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "csrf_flash=deadbeef; Path=/"},
                    text="<html><body><form method='POST'><input name='username'><input name='password'></form>Invalid credentials</body></html>",
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html><body><form method='POST' action='/login'><input name='username'><input name='password'></form></body></html>",
            )

        # Logout trap: destroys session
        if path == "/logout":
            cookie = request.headers.get("cookie", "")
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("session_token="):
                    self.logged_out_sessions.add(part.split("=", 1)[1])
            return httpx.Response(302, headers={"Location": "/"})

        # Auth-gated routes
        if path in ("/portal", "/admin", "/settings") or path.startswith("/api/records/"):
            if not self._is_authenticated(request):
                return httpx.Response(302, headers={"Location": "/login"})
            if path == "/settings" and request.method == "POST":
                self.db_mutated = True
                return httpx.Response(200, text="<html><body>Settings updated</body></html>")
            if path.startswith("/api/records/"):
                rec_id = path.rsplit("/", 1)[-1]
                if rec_id in ("1", "2"):
                    return httpx.Response(
                        200,
                        json={"id": int(rec_id), "owner": f"user_{rec_id}", "ssn": f"000-00-000{rec_id}"},
                    )
                return httpx.Response(404, json={"error": "not found"})
            return httpx.Response(200, text=f"<html><body>Welcome to {path} <a href='/logout'>Logout</a></body></html>")

        # Vercel-style 404 with dynamic request ID on every response
        req_id = f"fra1::{uuid.uuid4().hex[:5]}-1795477437915-{uuid.uuid4().hex[:12]}"
        return httpx.Response(
            404,
            headers={"Server": "Vercel", "Content-Type": "text/plain"},
            text=f"The page could not be found\n\nNOT_FOUND\n\n{req_id}\n",
        )

    def as_transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


@pytest.fixture
def mock_server() -> AdversarialMockServer:
    return AdversarialMockServer()


@pytest.fixture
def mock_transport(mock_server: AdversarialMockServer) -> httpx.MockTransport:
    return mock_server.as_transport()
