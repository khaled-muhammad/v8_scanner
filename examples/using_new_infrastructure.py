"""
Example: Using the new Config Manager and Logging System.

This demonstrates how to use the improved infrastructure in your scans.
"""

from src.config import get_config
from src.utils.logging_config import setup_logging, get_logger

# Setup logging
setup_logging(level="INFO")
logger = get_logger(__name__)

# Load configuration
config = get_config()

# Example usage
logger.info(f"🎯 Target: {config.get('target')}")
logger.info(f"📊 Max Depth: {config.get('max_depth')}")
logger.info(f"⚡ Concurrency: {config.get('concurrency')}")

# Override from environment variable
# export V8_TARGET=https://example.com
target = config.get('target')
logger.info(f"✅ Final target: {target}")

# Save modified config
config.set('last_scan_time', '2025-11-29T00:00:00')
# config.save()  # Uncomment to actually save

logger.info("✅ Configuration loaded successfully!")
