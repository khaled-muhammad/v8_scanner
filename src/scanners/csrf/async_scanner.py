"""
CSRF Scanner Async Wrapper

Wraps the existing async CSRF scanner for use in async batch scanning.
"""
import logging
from typing import List, Dict, Any, Optional
from .scanner import CSRFScanner as OriginalCSRFScanner

logger = logging.getLogger(__name__)


class AsyncCSRFScanner:
    """
    Async CSRF scanner wrapper.
    
    Wraps the original CSRF scanner for async batch scanning contexts.
    """
    
    def __init__(self, config=None, client=None):
        self.config = config
        self.client = client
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
                config=self.config,
                client=self.client,
            )
        
        try:
            findings = await self.scanner.scan(url, param_list=[parameter] if parameter else None)
            return findings if findings else []
        
        except Exception as e:
            logger.error(f"AsyncCSRFScanner failed on {url}: {e}")
            return []
