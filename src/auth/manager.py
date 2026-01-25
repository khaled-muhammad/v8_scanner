import logging
import httpx
from typing import Dict, Optional, Any
from src.core.config import ScannerConfig

logger = logging.getLogger(__name__)

class AuthManager:
    """
    The Bouncer.
    Manages authentication state, logins, and session refreshing.
    """
    def __init__(self, config: ScannerConfig):
        self.config = config
        self.tokens: Dict[str, str] = {}
        self.cookies: Dict[str, str] = {}
        
        # Parse static auth header if provided in config
        if self.config.auth_header:
            key, val = self.config.auth_header.split(":", 1)
            self.tokens[key.strip()] = val.strip()

    async def login(self, client: httpx.AsyncClient) -> bool:
        """
        Perform a login request to obtain a session.
        """
        if not self.config.auth_url or not self.config.auth_data:
            return False

        logger.info(f"[Auth] Attempting login to {self.config.auth_url}...")
        
        try:
            # Determine if JSON or Form data
            # Simple heuristic: if it looks like JSON, treat as JSON? 
            # For now, let's assume JSON if not specified, 
            # In a real tool we'd parse this more carefully or accept a flag.
            
            # We'll try to parse auth_data as JSON
            import json
            try:
                payload = json.loads(self.config.auth_data)
                resp = await client.post(self.config.auth_url, json=payload)
            except json.JSONDecodeError:
                # Fallback to form data? Or just assume it's raw string? 
                # Let's try to parse "user=foo&pass=bar" style?
                # For MVP simplicity, let's assume the user provides JSON string for auth_data
                logger.error("[Auth] auth_data must be valid JSON for now.")
                return False

            if resp.status_code in (200, 201):
                logger.info("[Auth] Login successful!")
                
                # Capture Cookies
                for cookie in resp.cookies:
                    self.cookies[cookie.name] = cookie.value
                
                # Capture Tokens (Simple heuristic: look for 'token', 'access_token' in JSON response)
                if "application/json" in resp.headers.get("Content-Type", ""):
                    try:
                        data = resp.json()
                        if "token" in data:
                            self.tokens["Authorization"] = f"Bearer {data['token']}"
                        elif "access_token" in data:
                            self.tokens["Authorization"] = f"Bearer {data['access_token']}"
                    except Exception as e:  # noqa: BLE001
                        pass  # Logged above or intentional skip
                
                return True
            else:
                logger.error(f"[Auth] Login failed with status {resp.status_code}")
                return False
                
        except Exception as e:
            logger.error(f"[Auth] Login exception: {e}")
            return False

    async def refresh_session(self, client: httpx.AsyncClient) -> bool:
        """
        Attempt to refresh the session by re-logging in.
        """
        logger.warning("[Auth] Session expired! Refreshing...")
        return await self.login(client)

    def get_headers(self) -> Dict[str, str]:
        """
        Return current valid auth headers.
        """
        return self.tokens.copy()

    def get_cookies(self) -> Dict[str, str]:
        """
        Return current valid cookies.
        """
        return self.cookies.copy()
