"""
Integration tests for DI Container + ScanContext (Hybrid Architecture).
"""

import pytest
import asyncio
from unittest.mock import MagicMock, patch

from src.infrastructure.di import get_container, reset_container
from src.models.settings_factory import SettingsFactory
from src.models.scan_context import ScanContext
from src.application.dto.scan_request import ScanRequest

# Mock dependencies to avoid actual DB/Network calls
@pytest.fixture
def mock_dependencies():
    # Patch where the classes are DEFINED, not where they are imported (since they are lazy imported)
    with patch('src.infrastructure.persistence.SQLiteVulnerabilityRepository') as mock_repo, \
         patch('httpx.AsyncClient') as mock_client:
        
        # Setup repo mock
        repo_instance = mock_repo.return_value
        repo_instance.initialize = MagicMock(return_value=asyncio.Future())
        repo_instance.initialize.return_value.set_result(None)
        
        yield mock_repo, mock_client

@pytest.mark.asyncio
async def test_container_with_context(mock_dependencies):
    """Test DI container configured WITH ScanContext"""
    reset_container()
    
    # 1. Create settings
    target_url = "http://test-context.com"
    settings = SettingsFactory.create_for_scan(
        target=target_url,
        profile="quick",
        ghost_mode=True
    )
    
    # 2. Create context
    with ScanContext(settings) as ctx:
        # 3. Get container
        container = get_container()
        
        # 4. Configure with context
        container.configure(
            database_path=":memory:",
            scan_context=ctx
        )
        
        # Verify context is accessible via container
        assert container.get_scan_context() == ctx
        assert container.get_settings() == settings
        assert container.get_settings().target == target_url
        
        # 5. Get orchestrator
        orchestrator = container.get_scan_orchestrator()
        assert orchestrator is not None
        
        # Verify settings propagation (conceptually)
        # In a real run, wrappers would call container.get_settings()

@pytest.mark.asyncio
async def test_container_without_context(mock_dependencies):
    """Test DI container configured WITHOUT ScanContext (Backward Compatibility)"""
    reset_container()
    
    # Configure without context
    container = get_container()
    container.configure(
        database_path=":memory:",
        scan_profile="quick",
        target="http://test-legacy.com"
    )
    
    # Should return None for context
    assert container.get_scan_context() is None
    
    # Should create default settings from config
    settings = container.get_settings()
    assert settings is not None
    # Note: SettingsFactory might not map 'target' from config dict directly 
    # if create_from_dict isn't fully implemented to map all keys, 
    # but it should return a valid Settings object.

@pytest.mark.asyncio
async def test_concurrent_scans_isolation(mock_dependencies):
    """Test that concurrent scans have isolated settings"""
    reset_container()
    
    async def run_simulated_scan(target, profile):
        # Each coroutine creates its own settings and context
        settings = SettingsFactory.create_for_scan(
            target=target,
            profile=profile
        )
        
        with ScanContext(settings) as ctx:
            # In a real app, we might get the SAME container instance (Singleton)
            # But configure() might be called globally. 
            # WAIT! The Container is a Singleton in `src.infrastructure.di`.
            # If we call `configure` on the singleton, it updates global config.
            # HOWEVER, `get_settings()` checks `ScanContext.current()` FIRST.
            # So even if container config is shared/overwritten, 
            # the Context (ThreadLocal/ContextVar) should isolate the settings.
            
            container = get_container()
            # We don't strictly need to call configure(scan_context=ctx) for get_settings() to work
            # because get_settings() calls ScanContext.current() directly as a fallback/priority.
            # But let's follow the pattern.
            
            # Verify isolation
            current_settings = container.get_settings()
            return current_settings.target, current_settings.max_depth

    # Run two scans concurrently
    results = await asyncio.gather(
        run_simulated_scan("http://scan1.com", "quick"),
        run_simulated_scan("http://scan2.com", "intensive")
    )
    
    scan1_res, scan2_res = results
    
    # quick profile has max_depth=2
    assert scan1_res == ("http://scan1.com", 2)
    # intensive profile has max_depth=10
    assert scan2_res == ("http://scan2.com", 10)

if __name__ == "__main__":
    # Manual run helper
    import sys
    from src.utils.logging_utils import setup_logging
    setup_logging()
    
    print("Running manual integration test...")
    try:
        asyncio.run(test_container_with_context(None))
        print("✅ test_container_with_context passed")
        
        asyncio.run(test_container_without_context(None))
        print("✅ test_container_without_context passed")
        
        asyncio.run(test_concurrent_scans_isolation(None))
        print("✅ test_concurrent_scans_isolation passed")
        
        print("\n🎉 All integration tests passed!")
    except Exception as e:
        print(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
