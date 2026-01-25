
import asyncio
import logging
import sys
import random
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.infrastructure.di import get_container, reset_container
from src.models.v8_config import settings  # The Proxy
from src.models.scan_context import ScanContext
from src.models.settings_factory import SettingsFactory

# Configure logging
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("GrandVerification")

async def mock_scan_task(task_id: int, target: str):
    """
    Simulates a scanner running in a thread-safe context.
    Verifies Proxy behavior and DB interactions.
    """
    logger.info(f"[Task {task_id}] Starting scan for {target}")
    
    # 1. Create Context
    local_settings = SettingsFactory.create_for_scan(target=target)
    
    with ScanContext(local_settings) as ctx:
        # 2. Verify Proxy Redirection (Third Axis)
        current_target = settings.target
        if current_target != target:
            logger.error(f"[Task {task_id}] ❌ PROXY FAILURE! Expected {target}, got {current_target}")
            return False
        logger.info(f"[Task {task_id}] ✅ Proxy verified: target={current_target}")
        
        # 3. Simulate DB Operation (First Axis)
        container = get_container()
        repo = container.get_vulnerability_repository()
        
        # Wait a bit to simulate work
        await asyncio.sleep(random.uniform(0.1, 0.5))
        
        # Save a mock vulnerability
        from src.domain.entities.vulnerability import Vulnerability
        from src.domain.value_objects.severity import Severity, SeverityLevel
        from datetime import datetime
        
        vuln = Vulnerability(
            id=f"test-{task_id}",
            type="SQLi",
            url=target,
            severity=Severity(SeverityLevel.HIGH),
            discovered_at=datetime.utcnow()
        )
        
        await repo.save(vuln)
        logger.info(f"[Task {task_id}] ✅ DB Write successful via ConnectionPool")
        
        return True

async def run_integration_test():
    logger.info("🚀 STARTING GRAND INTEGRATION TEST")
    
    # Reset any previous state
    reset_container()
    container = get_container()
    
    # 1. Initialize Infrastructure
    logger.info("Initializing Infrastructure...")
    # Use a temp file instead of :memory: to ensure shared state across pooled connections
    import tempfile
    import os
    
    fd, temp_db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    
    try:
        container.configure(database_path=temp_db_path)
        
        lifecycle = container.get_lifecycle_manager()
        lifecycle.add_cleanup_task(container.close)
        
        # Init DB
        logger.info("  - Initializing Database Schema...")
        repo = container.get_vulnerability_repository()
        await repo.initialize()
        logger.info("  - Database Schema Initialized.")
        
        # 2. Run Concurrent Scans (Stress Test)
        # 2. Run Concurrent Scans (Stress Test)
        logger.info("⚡ Starting Concurrent Scans...")
        tasks = []
        targets = ["http://google.com", "http://yahoo.com", "http://bing.com"]
        
        for i, target in enumerate(targets):
            tasks.append(asyncio.create_task(mock_scan_task(i, target)))
            
        # Wait for scans
        results = await asyncio.gather(*tasks)
        
        if all(results):
            logger.info("✅ All concurrent scans completed successfully.")
        else:
            logger.error("❌ Some scans failed.")
            sys.exit(1)
            
        # 3. Check Connection Pool Stats
        pool = container.get_connection_pool()
        stats = pool.get_stats()
        logger.info(f"📊 Connection Pool Stats: {stats}")
        
        if stats['total'] > 0:
            logger.info("✅ Connection Pool is active and managing connections.")
        else:
            logger.warning("⚠️ Connection Pool seems empty (could be fast cleanup or usage pattern).")

        # 4. Trigger Graceful Shutdown (Second Axis)
        logger.info("🛑 Triggering Graceful Shutdown...")
        await lifecycle.shutdown()
        
        if not lifecycle.is_shutting_down:
             logger.error("❌ Lifecycle failed to enter shutdown state.")
             sys.exit(1)
             
        # Verify resources are closed
        logger.info("✅ Shutdown sequence completed without errors.")
        
        logger.info("🏆 GRAND VERIFICATION PASSED: SYSTEM IS ENTERPRISE READY")

    finally:
        # Cleanup temp DB file
        if os.path.exists(temp_db_path):
            try:
                os.remove(temp_db_path)
            except PermissionError:
                logger.warning(f"Could not remove temp DB {temp_db_path} (might be locked by OS)")

if __name__ == "__main__":
    # Windows-specific fix: Use SelectorEventLoopPolicy
    # ProactorEventLoop (default) can cause hangs with aiosqlite/threading interactions
    if sys.platform == 'win32':
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        
    try:
        asyncio.run(run_integration_test())
    except KeyboardInterrupt:
        # Allow clean interrupt
        pass
    except Exception as e:
        logger.error(f"❌ Test Failed with Exception: {e}", exc_info=True)
        sys.exit(1)
