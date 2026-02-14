"""
OOB Client - Out-of-Band Callback Coordinator.

WARNING: Relying on standard DNS OOB is fragile and potentially leaks 
correlation IDs over unencrypted DNS upstream queries. This tool uses 
UUIDs for mimicry, but real-world OpSec requires tunnelled/encrypted DNS 
or a dedicated secure callback infrastructure.
"""
import logging
import time
import asyncio
from datetime import datetime
from typing import Optional, Tuple, List, Dict, Any

from .types import OOBProtocol, VulnCategory, OOBCallback, OOBPayload
from .payloads import PayloadGenerator
from .monitor import CallbackMonitor

logger = logging.getLogger(__name__)

class OOBClient:
    """
    Coordinator for OOB operations.
    Delegates to PayloadGenerator and CallbackMonitor.
    """
    
    def __init__(
        self,
        domain: Optional[str] = None,
        provider: str = "local_secure", # Changed default from interactsh
        stealth_mode: bool = True,
        enable_auto_exploit: bool = False,
        allow_public_interactsh: bool = False # EXPLICIT CONSENT REQUIRED
    ):
        self.domain = domain
        self.provider = provider
        self.stealth_mode = stealth_mode
        self.enable_auto_exploit = enable_auto_exploit
        
        # Security Guardrails
        if provider == "interactsh" and not allow_public_interactsh:
            raise ValueError(
                "OPSEC VIOLATION: Using public 'interactsh' server without explicit consent is forbidden. "
                "This leaks target data to third parties. "
                "Set allow_public_interactsh=True if you really mean to do this, or use 'local_secure'."
            )

        # Initialize Monitor
        self.monitor = CallbackMonitor(domain, provider)
        
        # State
        self.active_payloads: Dict[str, OOBPayload] = {}
        self.callbacks: Dict[str, List[OOBCallback]] = {}
        
        logger.info(f"OOBClient initialized (provider={provider}, stealth={stealth_mode})")

    def generate_payload(
        self,
        protocol: OOBProtocol,
        vuln_category: VulnCategory,
        exfiltrate_data: Optional[str] = None,
        multi_stage: bool = False
    ) -> Tuple[str, str]:
        """Generate payload and output string."""
        payload_id = self._generate_id()
        callback_url = self._build_callback_url(payload_id, protocol)
        
        payload_str = PayloadGenerator.build_payload(
            protocol=protocol,
            vuln_category=vuln_category,
            callback_url=callback_url,
            payload_id=payload_id,
            exfiltrate_data=exfiltrate_data,
            multi_stage=multi_stage,
            stealth_mode=self.stealth_mode
        )
        
        # Track
        self.active_payloads[payload_id] = OOBPayload(
            payload_id=payload_id,
            payload=payload_str,
            protocol=protocol,
            vuln_category=vuln_category,
            callback_url=callback_url,
            created_at=datetime.now()
        )
        
        return payload_id, payload_str

    async def check_callbacks(self, payload_id: str, timeout: int = 10) -> List[OOBCallback]:
        """Check for callbacks via Monitor."""
        start = time.time()
        found = []
        try:
            while time.time() - start < timeout:
                new_cbs = await self.monitor.poll_callbacks(payload_id)
                if new_cbs:
                    for cb in new_cbs:
                        analyzed = self.monitor.analyze_callback(cb)
                        found.append(analyzed)
                        # Store
                        if payload_id not in self.callbacks:
                            self.callbacks[payload_id] = []
                        self.callbacks[payload_id].append(analyzed)
                    break
                await asyncio.sleep(0.5)
        except Exception as e:
            logger.error(f"[OOBClient] Error checking callbacks for {payload_id}: {e}")
        return found
        
    def _generate_id(self) -> str:
        """Generate cryptographically secure random UUID."""
        import uuid
        import secrets
        
        # We always use UUIDs now for professional mimicry
        return uuid.uuid4().hex

    def _build_callback_url(self, payload_id: str, protocol: OOBProtocol) -> str:
        base = self.domain or "localhost"
        if protocol == OOBProtocol.DNS:
            return f"{payload_id}.{base}"
        elif protocol in [OOBProtocol.HTTP, OOBProtocol.HTTPS]:
            return f"{protocol.value}://{payload_id}.{base}/cb"
        return f"{payload_id}.{base}"
