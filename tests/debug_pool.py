
import asyncio
import logging
import sys
import os
from pathlib import Path

# Add project root
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.infrastructure.persistence.connection_pool import ConnectionPool, PoolConfig

logging.basicConfig(level=logging.DEBUG, format='%(asctime)s %(message)s')
logger = logging.getLogger("DebugPool")

async def test_pool():
    logger.info("1. Starting Test")
    
    db_path = "debug_test.db"
    
    # Clean up previous
    if os.path.exists(db_path):
        os.remove(db_path)
        
    logger.info(f"2. Creating Pool for {db_path}")
    pool = ConnectionPool(db_path, PoolConfig(min_size=1, max_size=5))
    
    logger.info("3. Initializing Pool...")
    # This should create min_size (1) connection
    await pool.initialize()
    logger.info("4. Pool Initialized.")
    
    stats = pool.get_stats()
    logger.info(f"5. Stats after init: {stats}")
    
    logger.info("6. Acquiring connection...")
    async with pool.acquire() as conn:
        logger.info("7. Connection acquired.")
        logger.info("8. Executing query...")
        async with conn.execute("SELECT 1") as cursor:
            row = await cursor.fetchone()
            logger.info(f"9. Result: {row}")
            
    logger.info("10. Connection returned.")
    
    await pool.close()
    logger.info("11. Pool closed.")
    
    if os.path.exists(db_path):
        os.remove(db_path)

if __name__ == "__main__":
    try:
        if sys.platform == 'win32':
             asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        asyncio.run(test_pool())
    except KeyboardInterrupt:
        pass
    except Exception as e:
        logger.error(f"FAILURE: {e}", exc_info=True)
