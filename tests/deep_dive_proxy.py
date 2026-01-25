
import sys
import os
import json
import logging
import unittest
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.models.v8_config import settings, Settings, ContextAwareSettingsProxy
from src.models.scan_context import ScanContext

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("ProxyTest")

class TestThirdAxisProxy(unittest.TestCase):
    
    def test_01_fallback_behavior(self):
        """Test that settings work even without an active context (Fallback)."""
        logger.info("Testing Fallback Behavior...")
        # Should return default values
        self.assertEqual(settings.target, "https://example.com")
        self.assertTrue(settings.bug_bounty_mode)
        logger.info("✅ Fallback works.")

    def test_02_context_isolation(self):
        """Test that settings properly redirect to the active context."""
        logger.info("Testing Context Isolation...")
        
        # Create a specific settings object
        custom_settings = Settings(target="http://isolated.com", bug_bounty_mode=False)
        
        # Enter context
        with ScanContext(custom_settings) as ctx:
            # Proxy should now reflect the custom settings
            self.assertEqual(settings.target, "http://isolated.com")
            self.assertFalse(settings.bug_bounty_mode)
            
            # Verify identity: it's not the same object, but acts like it
            # settings is a proxy, ctx.settings is the real object
            self.assertNotEqual(id(settings), id(ctx.settings))
            
        # Exit context - should revert to fallback
        self.assertEqual(settings.target, "https://example.com")
        logger.info("✅ Context Redirection works.")

    def test_03_split_brain_prevention(self):
        """Test preventing Split-Brain: Update context, check proxy."""
        logger.info("Testing Split-Brain Prevention...")
        
        with ScanContext(Settings()) as ctx:
            # Update the context directly
            ctx.settings.ghost_mode = False 
            # Note: ghost_mode isn't a direct field in Settings pydantic model in the provided file, 
            # checking one that is: 'stealth_mode' or injecting dynamic attribs if extra allowed
            ctx.settings.stealth_mode = False
            
            # Check Proxy
            self.assertFalse(settings.stealth_mode)
            logger.info("✅ Proxy reflects context updates instantly.")

    def test_04_type_compatibility(self):
        """Test isinstance checks (Limit of Proxy)."""
        logger.info("Testing Type Compatibility...")
        # The proxy itself is NOT an instance of Settings class, 
        # unless we did some metaclass magic. 
        # But let's see if it behaves enough like one.
        
        # This is expected to FAIL if code does `isinstance(settings, Settings)`
        # Let's verify if that's a breaking change we need to accept or fix.
        is_instance = isinstance(settings, Settings)
        logger.info(f"isinstance(settings, Settings) = {is_instance}")
        
        # If this is False, we might need a workaround if legacy code relies on it.
        # But for "Logic" test, we care about behavior.

    def test_05_serialization(self):
        """Test json serialization."""
        logger.info("Testing Serialization...")
        with ScanContext(Settings(target="http://serialize.me")):
             # Pydantic's model_dump should work if called on the underlying object
             # But on the proxy? 
             # The proxy forwards getattr, so settings.model_dump() calls the underlying method.
             data = settings.model_dump()
             self.assertEqual(data['target'], "http://serialize.me")
             logger.info("✅ model_dump() forwarded successfully.")

    def test_06_mutation_test(self):
        """Test if we can write to settings (Should write to context)."""
        logger.info("Testing Mutation...")
        with ScanContext(Settings()) as ctx:
            settings.target = "http://mutated.com"
            self.assertEqual(ctx.settings.target, "http://mutated.com")
            logger.info("✅ Mutation delegated to context.")

if __name__ == "__main__":
    unittest.main()
