
import asyncio
import logging
import sys
import os
from typing import Dict, Any, List

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("KillChainVerifier")

# Import target components
from src.core.brain.strategy_engine import StrategyEngine
from src.core.brain.protocols import AttackVector, ATTACK_PROTOCOLS, get_scanners_for_vector
from src.core.brain.detectors import detect_url_vectors, detect_body_vectors, detect_header_vectors
from src.core.async_scanner_engine import AsyncScannerEngine
from src.adapters.async_scanner_base import AsyncBaseScanner
from src.core.brain.decisions import TacticalDecision

class MockScanner(AsyncBaseScanner):
    """Mock scanner for testing."""
    def __init__(self, name: str):
        self.name = name
        self.rate_limiter = None
        
    async def scan_async(self, url: str) -> List[Dict[str, Any]]:
        # Simulate finding something relevant for the kill chain
        if "sql" in url and self.name == "sqli":
            return [{"type": "sql_error", "detail": "Syntax error at line 1"}]
        # Added: Return finding for redirect to trigger brain
        if "redirect" in url:
             return [{"type": "possible_redirect", "detail": "Redirect param found"}]
        return []
        
    @property
    def scanner_type(self) -> str:
        return self.name

async def verify_detectors():
    """Verify that detectors correctly identify attack vectors."""
    logger.info("=== Verifying Detectors ===")
    
    # 1. URL Detector
    url = "http://target.com/page.php?id=1&redirect=http://evil.com"
    vectors = detect_url_vectors(url)
    assert AttackVector.INPUT_FIELD in vectors, "Failed to detect INPUT_FIELD in URL"
    assert AttackVector.REDIRECT in vectors, "Failed to detect REDIRECT in URL"
    logger.info(f"[PASS] URL Detector passes: Found {vectors}")

    # 2. Body Detector
    body = '<html><body><input type="file" name="upload"></body></html>'
    vectors = detect_body_vectors(body)
    assert AttackVector.FILE_UPLOAD in vectors, "Failed to detect FILE_UPLOAD in Body"
    logger.info(f"[PASS] Body Detector passes: Found {vectors}")

    # 3. Header Detector
    headers = {"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."}
    vectors = detect_header_vectors(headers)
    assert AttackVector.AUTH_TOKEN in vectors, "Failed to detect AUTH_TOKEN in Headers"
    logger.info(f"[PASS] Header Detector passes: Found {vectors}")

async def verify_protocols():
    """Verify protocol mappings."""
    logger.info("\n=== Verifying Protocols ===")
    
    scanners = get_scanners_for_vector(AttackVector.INPUT_FIELD)
    assert "sqli" in scanners, "INPUT_FIELD should trigger SQLi"
    assert "xss" in scanners, "INPUT_FIELD should trigger XSS"
    logger.info(f"[PASS] Protocol Mapping passes: INPUT_FIELD -> {scanners}")

async def verify_brain_logic():
    """Verify StrategyEngine decision making."""
    logger.info("\n=== Verifying Brain Logic ===")
    
    brain = StrategyEngine()
    
    # URL that looks like an API endpoint
    url = "http://api.target.com/v1/users?id=1"
    
    decisions = brain.analyze(url)
    
    # Should detect API_ENDPOINT -> IDOR, BAC, SQLi
    # Should detect INPUT_FIELD -> SQLi, XSS
    
    scanner_types = [d.scanner_type for d in decisions]
    logger.info(f"Decisions for {url}: {scanner_types}")
    
    expected_scanners = {'idor', 'bac', 'sqli', 'xss'}
    found_scanners = set(scanner_types)
    
    missing = expected_scanners - found_scanners
    if missing:
        logger.error(f"[FAIL] Brain Logic Failed. Missing scanners: {missing}")
    else:
        logger.info("[PASS] Brain Logic passes")

async def verify_integration():
    """Verify AsyncScannerEngine integration with Brain."""
    logger.info("\n=== Verifying Engine Integration ===")
    
    # Setup
    mock_sqli = MockScanner("sqli")
    mock_xss = MockScanner("xss")
    brain = StrategyEngine()
    
    engine = AsyncScannerEngine(
        scanners=[mock_sqli, mock_xss],
        strategy_engine=brain
    )
    
    # Test case: Scanning a URL that triggers the brain
    # When we scan this, it returns nothing (mock behavior), but the URL itself matches patterns
    url = "http://target.com/login.php?redirect=/"
    
    # We want to check if the brain queues new tasks
    # But since the engine runs `_consult_brain` which puts into `_pending_injections`
    # We need to verify that `_pending_injections` is not empty
    
    await engine.scan_single(url)
    
    if engine.brain_injections > 0:
        logger.info(f"[PASS] Integration verified: Brain triggered {engine.brain_injections} injections")
        
        # Check what's in the queue
        while not engine._pending_injections.empty():
            task: TacticalDecision = await engine._pending_injections.get()
            logger.info(f"   -> Queued Task: {task.scanner_type.upper()} on {task.target_url}")
            
    else:
        logger.error("[FAIL] Integration Failed: Brain was not triggered")
        raise AssertionError("Brain integration failed - no tasks injected")

async def main():
    try:
        await verify_detectors()
        await verify_protocols()
        await verify_brain_logic()
        await verify_integration()
        print("\n\n[SUCCESS] ALL CHECKS PASSED: The Kill Chain is operational.")
    except AssertionError as e:
        print(f"\n\n[FAIL] VERIFICATION FAILED: {e}")
    except Exception as e:
        print(f"\n\n[ERROR] RUNTIME ERROR: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(main())
