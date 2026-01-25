"""
Comprehensive unit tests for ScanContext.

This module tests all functionality of the ScanContext class to ensure
100% reliability and thread-safety.

Author: V-8 Scanner Team
Version: 1.0.0
"""

import pytest
import asyncio
from pathlib import Path
import sys

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.models.scan_context import ScanContext, ContextHelper
from src.models.v8_config import Settings


class TestScanContextCreation:
    """Test ScanContext creation and initialization."""
    
    def test_create_with_settings(self):
        """Test creating context with Settings instance."""
        settings = Settings(target="http://test.com")
        ctx = ScanContext(settings)
        
        assert ctx.settings is not None
        assert ctx.settings.target == "http://test.com"
        assert ctx._token is None  # Not entered yet
        assert isinstance(ctx._context_id, int)
    
    def test_create_without_settings(self):
        """Test creating context without Settings (creates new)."""
        ctx = ScanContext()
        
        assert ctx.settings is not None
        assert isinstance(ctx.settings, Settings)
    
    def test_create_with_overrides(self):
        """Test creating context with settings overrides."""
        base_settings = Settings(target="http://base.com", max_depth=5)
        ctx = ScanContext(base_settings, max_depth=10)
        
        assert ctx.settings.target == "http://base.com"  # Inherited
        assert ctx.settings.max_depth == 10  # Overridden
    
    def test_create_from_kwargs(self):
        """Test creating context from keyword arguments."""
        ctx = ScanContext(target="http://kwargs.com", concurrency=20)
        
        assert ctx.settings.target == "http://kwargs.com"
        assert ctx.settings.concurrency == 20


class TestContextManager:
    """Test context manager protocol."""
    
    def test_context_manager_enter_exit(self):
        """Test basic context manager functionality."""
        settings = Settings(target="http://test.com")
        
        # Before entering
        assert ScanContext.try_current() is None
        
        with ScanContext(settings) as ctx:
            # Inside context
            assert ctx is not None
            current = ScanContext.current()
            assert current is ctx
            assert current.settings.target == "http://test.com"
        
        # After exiting
        assert ScanContext.try_current() is None
    
    def test_nested_contexts(self):
        """Test nested context managers."""
        settings1 = Settings(target="http://site1.com")
        settings2 = Settings(target="http://site2.com")
        
        with ScanContext(settings1) as ctx1:
            assert ScanContext.current_settings().target == "http://site1.com"
            
            with ScanContext(settings2) as ctx2:
                # Inner context is active
                assert ScanContext.current_settings().target == "http://site2.com"
                assert ctx2 is not ctx1
            
            # Back to outer context
            assert ScanContext.current_settings().target == "http://site1.com"
    
    def test_exception_in_context(self):
        """Test context properly exits on exception."""
        settings = Settings(target="http://test.com")
        
        with pytest.raises(ValueError):
            with ScanContext(settings):
                # Context is active
                assert ScanContext.current() is not None
                raise ValueError("Test exception")
        
        # Context should be cleaned up
        assert ScanContext.try_current() is None
    
    def test_context_reentry_fails(self):
        """Test that reentering same context raises error."""
        ctx = ScanContext()
        
        with ctx:
            # Try to enter again
            with pytest.raises(RuntimeError, match="already entered"):
                ctx.__enter__()


class TestContextAccess:
    """Test accessing current context."""
    
    def test_current_with_active_context(self):
        """Test getting current context when active."""
        settings = Settings(target="http://test.com")
        
        with ScanContext(settings):
            current = ScanContext.current()
            assert current is not None
            assert current.settings.target == "http://test.com"
    
    def test_current_without_context_raises(self):
        """Test getting current context without active raises."""
        with pytest.raises(RuntimeError, match="No active ScanContext"):
            ScanContext.current()
    
    def test_current_settings_shortcut(self):
        """Test current_settings() shortcut."""
        settings = Settings(target="http://test.com", max_depth=7)
        
        with ScanContext(settings):
            current_settings = ScanContext.current_settings()
            assert current_settings.target == "http://test.com"
            assert current_settings.max_depth == 7
    
    def test_try_current_safe(self):
        """Test try_current() doesn't raise."""
        # Without context
        assert ScanContext.try_current() is None
        
        # With context
        with ScanContext():
            assert ScanContext.try_current() is not None


class TestContextManualManagement:
    """Test manual context management."""
    
    def test_set_current_manually(self):
        """Test manually setting current context."""
        ctx = ScanContext(target="http://manual.com")
        
        # Set manually
        ScanContext.set_current(ctx)
        
        try:
            assert ScanContext.current() is ctx
            assert ScanContext.current_settings().target == "http://manual.com"
        finally:
            ScanContext.clear()
    
    def test_clear_context(self):
        """Test clearing current context."""
        ctx = ScanContext()
        ScanContext.set_current(ctx)
        
        assert ScanContext.try_current() is not None
        
        ScanContext.clear()
        
        assert ScanContext.try_current() is None


class TestContextFactory:
    """Test context factory methods."""
    
    def test_create_factory(self):
        """Test create() factory method."""
        ctx = ScanContext.create(
            target="http://factory.com",
            max_depth=15
        )
        
        assert ctx.settings.target == "http://factory.com"
        assert ctx.settings.max_depth == 15
    
    def test_fork_context(self):
        """Test forking context with modifications."""
        base_ctx = ScanContext(target="http://base.com", max_depth=5)
        
        forked_ctx = base_ctx.fork(max_depth=20, concurrency=30)
        
        # Forked has modifications
        assert forked_ctx.settings.max_depth == 20
        assert forked_ctx.settings.concurrency == 30
        
        # Forked inherits other settings
        assert forked_ctx.settings.target == "http://base.com"
        
        # Original unchanged
        assert base_ctx.settings.max_depth == 5
        
        # Different instances
        assert forked_ctx is not base_ctx


class TestContextIsolation:
    """Test that contexts are properly isolated."""
    
    def test_concurrent_contexts_isolated(self):
        """Test concurrent contexts don't interfere."""
        settings1 = Settings(target="http://site1.com")
        settings2 = Settings(target="http://site2.com")
        
        results = []
        
        async def worker1():
            with ScanContext(settings1):
                await asyncio.sleep(0.01)
                target = ScanContext.current_settings().target
                results.append(('worker1', target))
                assert target == "http://site1.com"
        
        async def worker2():
            with ScanContext(settings2):
                await asyncio.sleep(0.01)
                target = ScanContext.current_settings().target
                results.append(('worker2', target))
                assert target == "http://site2.com"
        
        async def run_test():
            # Run concurrently
            await asyncio.gather(worker1(), worker2())
        
        # Run the async test
        asyncio.run(run_test())
        
        # Both workers got their own settings
        assert len(results) == 2
        worker1_results = [r for r in results if r[0] == 'worker1']
        worker2_results = [r for r in results if r[0] == 'worker2']
        
        assert worker1_results[0][1] == "http://site1.com"
        assert worker2_results[0][1] == "http://site2.com"
        
        # Both workers got their own settings
        assert len(results) == 2
        worker1_results = [r for r in results if r[0] == 'worker1']
        worker2_results = [r for r in results if r[0] == 'worker2']
        
        assert worker1_results[0][1] == "http://site1.com"
        assert worker2_results[0][1] == "http://site2.com"


class TestContextHelper:
    """Test ContextHelper utilities."""
    
    def test_get_settings_safe_with_context(self):
        """Test get_settings_safe() with active context."""
        settings = Settings(target="http://helper.com")
        
        with ScanContext(settings):
            result = ContextHelper.get_settings_safe()
            assert result is not None
            assert result.target == "http://helper.com"
    
    def test_get_settings_safe_without_context(self):
        """Test get_settings_safe() without context."""
        result = ContextHelper.get_settings_safe()
        assert result is None
    
    def test_ensure_context_exists(self):
        """Test ensure_context() when context exists."""
        settings = Settings(target="http://existing.com")
        
        with ScanContext(settings):
            ctx = ContextHelper.ensure_context()
            assert ctx is not None
            assert ctx.settings.target == "http://existing.com"
    
    def test_ensure_context_creates(self):
        """Test ensure_context() creates when none exists."""
        # Start with no context
        assert ScanContext.try_current() is None
        
        # Ensure context (creates one)
        ctx = ContextHelper.ensure_context()
        
        try:
            assert ctx is not None
            assert ctx.settings is not None
            assert ScanContext.current() is ctx
        finally:
            ScanContext.clear()
    
    def test_ensure_context_with_defaults(self):
        """Test ensure_context() with default settings."""
        default_settings = Settings(target="http://default.com")
        
        ctx = ContextHelper.ensure_context(default_settings)
        
        try:
            assert ctx.settings.target == "http://default.com"
        finally:
            ScanContext.clear()
    
    def test_get_setting_helper(self):
        """Test get_setting() helper method."""
        settings = Settings(target="http://test.com", max_depth=10)
        
        with ScanContext(settings):
            # Existing setting
            target = ContextHelper.get_setting('target')
            assert target == "http://test.com"
            
            # With default
            missing = ContextHelper.get_setting('missing_key', default='default_value')
            assert missing == 'default_value'
        
    def test_get_setting_required(self):
        """Test get_setting() with required=True."""
        settings = Settings(target="http://test.com")
        
        with ScanContext(settings):
            # Should work
            target = ContextHelper.get_setting('target', required=True)
            assert target == "http://test.com"
        
        # Without context, should raise
        with pytest.raises(RuntimeError):
            ContextHelper.get_setting('target', required=True)


class TestContextEdgeCases:
    """Test edge cases and error conditions."""
    
    def test_context_repr(self):
        """Test string representation."""
        ctx = ScanContext(target="http://repr.com")
        repr_str = repr(ctx)
        
        assert 'ScanContext' in repr_str
        assert 'repr.com' in repr_str
    
    def test_multiple_exit_calls_safe(self):
        """Test multiple exit calls don't crash."""
        ctx = ScanContext()
        
        # Enter
        ctx.__enter__()
        
        # Exit once
        ctx.__exit__(None, None, None)
        
        # Exit again (should log warning but not crash)
        ctx.__exit__(None, None, None)
    
    def test_context_survives_coroutine_cancel(self):
        """Test context cleanup on asyncio cancellation."""
        settings = Settings(target="http://cancel.com")
        
        async def cancellable_task():
            with ScanContext(settings):
                await asyncio.sleep(10)  # Long sleep
        
        async def test_cancel():
            task = asyncio.create_task(cancellable_task())
            await asyncio.sleep(0.01)  # Let it start
            task.cancel()
            
            try:
                await task
            except asyncio.CancelledError:
                pass
            
            # Context should be cleaned up
            assert ScanContext.try_current() is None
        
        asyncio.run(test_cancel())


def test_full_workflow():
    """Integration test for complete workflow."""
    # Create settings
    settings = Settings(
        target="http://workflow.com",
        max_depth=10,
        concurrency=5
    )
    
    # Run in context
    with ScanContext(settings) as ctx:
        # Access settings
        assert ScanContext.current() is ctx
        assert ScanContext.current_settings().target == "http://workflow.com"
        
        # Fork for sub-task
        sub_ctx = ctx.fork(max_depth=3)
        with sub_ctx:
            assert ScanContext.current_settings().max_depth == 3
            assert ScanContext.current_settings().target == "http://workflow.com"
        
        # Back to original
        assert ScanContext.current_settings().max_depth == 10
    
    # Cleaned up
    assert ScanContext.try_current() is None


if __name__ == '__main__':
    pytest.main([__file__, '-v', '--tb=short'])
