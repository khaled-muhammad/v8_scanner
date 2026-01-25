"""
OOB Monitor - Callback monitoring and analysis.
"""
import time
import asyncio
import re
import logging
from typing import List, Dict, Optional, Any
import httpx
from datetime import datetime
import uuid

from .types import OOBCallback, OOBProtocol

logger = logging.getLogger(__name__)

class CallbackMonitor:
    """
    Monitors and analyzes OOB callbacks.
    """
    
    def __init__(self, domain: Optional[str], provider: str, interactsh_server: Optional[str] = None, interactsh_secret: Optional[str] = None):
        self.domain = domain
        self.provider = provider
        self.interactsh_server = interactsh_server
        self.interactsh_secret = interactsh_secret
        self.callbacks: Dict[str, List[OOBCallback]] = {}

    async def poll_callbacks(self, payload_id: str) -> List[OOBCallback]:
        """Poll for callbacks."""
        if not self.domain:
            return []
            
        try:
            if self.provider == "interactsh":
                return await self._poll_interactsh(payload_id)
            elif self.provider == "custom":
                return await self._poll_custom(payload_id)
        except Exception as e:
            logger.error(f"[OOB] Poll error: {e}")
            return []
        
        return []

    async def _poll_interactsh(self, payload_id: str) -> List[OOBCallback]:
        """Poll interactsh server."""
        callbacks = []
        correlation_id = self.domain.split('.')[0] if self.domain else None
        if not correlation_id:
            return []
            
        poll_url = f"https://{self.interactsh_server}/poll?id={correlation_id}"
        if self.interactsh_secret:
            poll_url += f"&secret={self.interactsh_secret}"
            
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(poll_url)
            if response.status_code == 200:
                data = response.json()
                if data and 'data' in data:
                    for item in data['data']:
                        callback = self._parse_interactsh_callback(item)
                        if callback:
                            callbacks.append(callback)
        return callbacks

    async def _poll_custom(self, payload_id: str) -> List[OOBCallback]:
        """Poll custom server."""
        poll_url = f"https://{self.domain}/api/callbacks?payload_id={payload_id}"
        callbacks = []
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(poll_url)
            if response.status_code == 200:
                 # Custom parsing logic here
                 pass  # Logged above or intentional skip
        return callbacks

    def _parse_interactsh_callback(self, item: dict) -> Optional[OOBCallback]:
        """Parse interactsh callback item."""
        try:
            protocol_map = {
                'dns': OOBProtocol.DNS,
                'http': OOBProtocol.HTTP,
                'https': OOBProtocol.HTTPS,
                'smtp': OOBProtocol.SMTP,
                'ftp': OOBProtocol.FTP,
                'smb': OOBProtocol.SMB,
                'ldap': OOBProtocol.LDAP,
            }
            protocol_str = item.get('protocol', 'http').lower()
            protocol = protocol_map.get(protocol_str, OOBProtocol.HTTP)
            
            ts_str = item.get('timestamp', '')
            try:
                timestamp = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
            except Exception as e:  # noqa: BLE001
                timestamp = datetime.now()
                
            return OOBCallback(
                callback_id=item.get('unique-id', str(uuid.uuid4())),
                protocol=protocol,
                timestamp=timestamp,
                source_ip=item.get('remote-address', 'unknown'),
                raw_data=item.get('raw-request', str(item)),
                vulnerability_confirmed=True
            )
        except Exception as e:
            logger.error(f"Parse error: {e}")
            return None

    def analyze_callback(self, callback: OOBCallback) -> OOBCallback:
        """Analyze callback for extracted data."""
        if callback.protocol == OOBProtocol.DNS:
            match = re.match(r'([^.]+)\.', callback.raw_data)
            if match:
                callback.extracted_data['exfiltrated'] = match.group(1)
        elif callback.protocol in [OOBProtocol.HTTP, OOBProtocol.HTTPS]:
            match = re.search(r'GET /([^ ]+)', callback.raw_data)
            if match:
                callback.extracted_data['path'] = match.group(1)
        
        callback.vulnerability_confirmed = True
        return callback
