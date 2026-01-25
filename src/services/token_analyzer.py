
import json
import base64
import time
from typing import Dict, Any, Optional

def detect_token_type(token: str) -> str:
    """
    Detect if string looks like a JWT token.
    Authentication Bearer tokens often start with eyJ...
    """
    if not token or not isinstance(token, str):
        return "unknown"
        
    parts = token.split(".")
    if len(parts) == 3:
        # Check if first part decodes to JSON with typ:JWT or alg:
        try:
            header_json = base64.urlsafe_b64decode(parts[0] + "==").decode()
            header = json.loads(header_json)
            if "alg" in header or header.get("typ") == "JWT":
                return "jwt"
        except Exception:
            pass
            
    return "unknown"

def get_token_claims(token: str) -> Dict[str, Any]:
    """Exract claims (payload) from JWT token."""
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        payload_json = base64.urlsafe_b64decode(parts[1] + "==").decode()
        return json.loads(payload_json)
    except Exception:
        return {}

def is_token_expired(token: str) -> bool:
    """Check if token is expired based on 'exp' claim."""
    claims = get_token_claims(token)
    if not claims or "exp" not in claims:
        return False
        
    try:
        exp = int(claims["exp"])
        # Buffer of 5 seconds
        return exp < (time.time() - 5)
    except (ValueError, TypeError):
        return False
