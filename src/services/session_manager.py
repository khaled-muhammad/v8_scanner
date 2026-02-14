
import logging
from typing import Dict, Any, Optional, List
import httpx

logger = logging.getLogger(__name__)

class SessionManager:
    """
    Manages session state, cookies, and authentication for scanners.
    """
    def __init__(self, base_url: str = ""):
        self.base_url = base_url
        self.client = httpx.AsyncClient(verify=False, timeout=30.0)
        self.headers: Dict[str, str] = {
            "User-Agent": "V-8 Scanner SessionManager"
        }
        self.cookies: Dict[str, str] = {}
        self.allowed_auth_domains: List[str] = []

    def set_allowed_auth_domains(self, domains: List[str]):
        self.allowed_auth_domains = domains

    async def ensure_async_client(self) -> httpx.AsyncClient:
        if self.client is None or self.client.is_closed:
            self.client = httpx.AsyncClient(verify=False, timeout=30.0, headers=self.headers, cookies=self.cookies)
        return self.client

    async def login_httpx(self, login_info: Dict[str, Any]) -> bool:
        """
        Attempt to login using provided credentials/flow.
        """
        if not login_info:
            return False
            
        url = login_info.get("url")
        if not url:
            logger.error("[SessionManager] Login failed: no URL provided in login_info")
            return False
        method = login_info.get("method", "POST")
        headers = login_info.get("headers", {})
        data = login_info.get("data")
        json_data = login_info.get("json")

        try:
            client = await self.ensure_async_client()
            if method == "POST":
                resp = await client.post(url, headers={**self.headers, **headers}, data=data, json=json_data)
            else:
                resp = await client.get(url, headers={**self.headers, **headers}, params=data)
                
            if resp.status_code < 400:
                # Harvest cookies/tokens
                for cookie in resp.cookies:
                    self.cookies[cookie.name] = cookie.value
                    
                # Store tokens if found in response (simple heuristic)
                if "token" in resp.text:
                    logger.debug("[SessionManager] Potential token found in response")
                    
                logger.info(f"[SessionManager] Login successful to {url}")
                return True
                
        except Exception as e:
            logger.error(f"[SessionManager] Login failed: {e}")
            
        return False

    async def logout_httpx(self):
        """Clear session state."""
        self.cookies.clear()
        self.headers = {"User-Agent": "V-8 Scanner SessionManager"}
        await self.client.aclose()
        self.client = httpx.AsyncClient(verify=False, timeout=30.0)
