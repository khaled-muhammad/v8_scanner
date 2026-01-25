
import logging
import asyncio
import httpx
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

async def resilient_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    data: Optional[Any] = None,
    json: Optional[Any] = None,
    follow_redirects: bool = True,
    attempts: int = 3,
    log: Optional[logging.Logger] = None,
    **kwargs
) -> Optional[httpx.Response]:
    """
    Execute an HTTP request with retry logic and error handling.
    
    Args:
        client: httpx AsyncClient
        method: HTTP method (GET, POST, etc.)
        url: Target URL
        headers: Request headers
        params: Query parameters
        data: Request body data
        json: Request body JSON
        follow_redirects: Whether to follow redirects
        attempts: Number of retry attempts
        log: Logger instance
        **kwargs: Additional arguments for client.request
        
    Returns:
        httpx.Response object or None if failed
    """
    if log is None:
        log = logger
        
    for attempt in range(attempts):
        try:
            response = await client.request(
                method,
                url,
                headers=headers,
                params=params,
                data=data,
                json=json,
                follow_redirects=follow_redirects,
                **kwargs
            )
            return response
        except httpx.RequestError as e:
            log.warning(f"Request failed (attempt {attempt+1}/{attempts}): {e}")
            if attempt < attempts - 1:
                await asyncio.sleep(0.5 * (attempt + 1))
        except Exception as e:
            log.error(f"Unexpected error in resilient_request: {e}")
            return None
            
    return None

def get_headers(session_manager=None, deterministic: bool = False) -> Dict[str, str]:
    """
    Get headers for a request, optionally using session manager.
    
    Args:
        session_manager: Optional SessionManager instance
        deterministic: If True, returns static headers (no random UA if not managed)
        
    Returns:
        Dictionary of headers
    """
    if session_manager:
        return session_manager.headers
    
    # Minimal default headers
    return {
        "User-Agent": "V-8 Scanner Elite",
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }
