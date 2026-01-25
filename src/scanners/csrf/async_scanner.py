"""
CSRF Scanner Async Wrapper

Wraps the existing async CSRF scanner to work with AsyncBaseScanner interface.
"""
import logging
from typing import List, Dict, Any, Optional
from ...adapters.async_scanner_base import AsyncBaseScanner
from .scanner import CSRFScanner as OriginalCSRFScanner

logger = logging.getLogger(__name__)


class AsyncCSRFScanner(AsyncBaseScanner):
    """
    Async CSRF scanner compatible with AsyncBaseScanner interface.
    
    Wraps the original CSRF scanner implementation.
    """
    
    def __init__(self, max_concurrent: int = 50):
        super().__init__(max_concurrent=max_concurrent)
        self.scanner = None
    
    async def scan_async(
        self, 
        url: str, 
        parameter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Scan URL for CSRF vulnerabilities.
        
        Args:
            url: Target URL
            parameter: Optional parameter (not used for CSRF)
        
        Returns:
            List of CSRF findings
        """
        # Lazy init scanner with our HTTP client
        if not self.scanner:
            self.scanner = OriginalCSRFScanner(
                client=self.client,
                db=None,  # Will be provided later
                rule_engine=None,  # Will be provided later
                settings=None,
                session_manager=None
            )
        
        # Start metrics
        if not self.scan_start_time:
            self.reset_metrics()
        
        try:
            # Run the original scanner
            findings = await self.scanner.scan(url, param_list=[parameter] if parameter else None)
            return findings if findings else []
        
        except Exception as e:
            logger.error(f"AsyncCSRFScanner failed on {url}: {e}")
            return []
