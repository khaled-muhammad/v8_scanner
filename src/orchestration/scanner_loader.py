"""
Scanner Loader - Dynamic scanner loading.
"""

import logging
from typing import Any, List, Optional, Tuple

logger = logging.getLogger(__name__)


# Scanner module mappings - pointing to new locations
SCANNER_MAP = {
    "sqli": ("src.scanners.sqli.scanner", "SQLIScanner"),
    "xss": ("src.scanners.xss.scanner", "XSSScanner"),
    "rce": ("src.scanners.rce.scanner", "RCEScanner"),
    "lfi": ("src.scanners.lfi.scanner", "LFIScanner"),
    "ssrf": ("src.scanners.ssrf.scanner", "SSRFScanner"),
    "jwt": ("src.scanners.jwt.scanner", "JWTScanner"),
    "idor": ("src.scanners.idor.scanner", "IDORScanner"),
    "csrf": ("src.scanners.csrf.scanner", "CSRFScanner"),
    "bac": ("src.scanners.bac.scanner", "BACScanner"),
    "open_redirect": ("src.scanners.open_redirect.scanner", "OpenRedirectScanner"),
    "info_disclosure": ("src.scanners.info_disclosure.scanner", "InfoDisclosureScanner"),
}


async def create_scanner(
    name: str,
    config: Any,
    client: Any,
) -> Optional[Any]:
    """
    Create scanner instance by name.
    
    Args:
        name: Scanner name (sqli, xss, etc.)
        config: ScannerConfig
        client: HTTP client
        
    Returns:
        Scanner instance or None
    """
    if name not in SCANNER_MAP:
        logger.warning(f"Unknown scanner: {name}")
        return None
    
    module_path, class_name = SCANNER_MAP[name]
    
    try:
        import importlib
        module = importlib.import_module(module_path)
        scanner_class = getattr(module, class_name)
        return scanner_class(config, client)
    except ImportError as e:
        logger.debug(f"Scanner {name} not available: {e}")
        return None
    except AttributeError as e:
        logger.debug(f"Scanner class {class_name} not found: {e}")
        return None


async def load_scanners(
    enabled_modules: List[str],
    config: Any,
    client: Any,
) -> List[Tuple[str, Any]]:
    """
    Load all enabled scanners.
    
    Args:
        enabled_modules: List of module names to load
        config: ScannerConfig
        client: HTTP client
        
    Returns:
        List of (name, scanner) tuples
    """
    scanners = []
    
    for name in enabled_modules:
        scanner = await create_scanner(name, config, client)
        if scanner:
            scanners.append((name, scanner))
            logger.debug(f"Loaded scanner: {name}")
    
    logger.info(f"Loaded {len(scanners)} scanners: {[s[0] for s in scanners]}")
    return scanners


__all__ = ["create_scanner", "load_scanners", "SCANNER_MAP"]
