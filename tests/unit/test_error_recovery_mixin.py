"""
Unit tests for ErrorRecoveryMixin.

Tests error tracking, partial results, and recovery decorators.
"""

import pytest
from src.core.base.mixins.error_recovery_mixin import (
    ErrorRecoveryMixin,
    with_graceful_degradation
)
from src.exceptions import (
    V8ScannerException,
    NetworkError,
    ConfigurationError
)


class TestErrorRecoveryMixin:
    """Test ErrorRecoveryMixin class."""
    
    @pytest.fixture
    def mixin(self):
        """Create ErrorRecoveryMixin instance."""
        return ErrorRecoveryMixin()
    
    def test_init(self, mixin):
        """Test initialization."""
        assert mixin._error_stats["total_errors"] == 0
        assert mixin._error_stats["recoverable_errors"] == 0
        assert mixin._error_stats["critical_errors"] == 0
        assert len(mixin._partial_results) == 0
    
    def test_track_recoverable_error(self, mixin):
        """Test tracking a recoverable error."""
        error = NetworkError("Test error")
        mixin.track_error(error)
        
        assert mixin._error_stats["total_errors"] == 1
        assert mixin._error_stats["recoverable_errors"] == 1
        assert mixin._error_stats["critical_errors"] == 0
        assert mixin._error_stats["errors_by_type"]["NetworkError"] == 1
    
    def test_track_critical_error(self, mixin):
        """Test tracking a critical error."""
        error = ConfigurationError("Test error")
        mixin.track_error(error)
        
        assert mixin._error_stats["total_errors"] == 1
        assert mixin._error_stats["recoverable_errors"] == 0
        assert mixin._error_stats["critical_errors"] == 1
    
    def test_track_multiple_errors(self, mixin):
        """Test tracking multiple errors."""
        mixin.track_error(NetworkError("Error 1"))
        mixin.track_error(NetworkError("Error 2"))
        mixin.track_error(ConfigurationError("Error 3"))
        
        assert mixin._error_stats["total_errors"] == 3
        assert mixin._error_stats["errors_by_type"]["NetworkError"] == 2
        assert mixin._error_stats["errors_by_type"]["ConfigurationError"] == 1
    
    def test_save_partial_result(self, mixin):
        """Test saving partial results."""
        result = {"section": "SQLi", "url": "https://test.com"}
        mixin.save_partial_result(result)
        
        assert len(mixin._partial_results) == 1
        assert mixin._partial_results[0] == result
    
    def test_get_partial_results(self, mixin):
        """Test getting partial results."""
        result1 = {"section": "XSS", "url": "https://test1.com"}
        result2 = {"section": "SQLi", "url": "https://test2.com"}
        
        mixin.save_partial_result(result1)
        mixin.save_partial_result(result2)
        
        results = mixin.get_partial_results()
        assert len(results) == 2
        assert results[0] == result1
        assert results[1] == result2
    
    def test_get_error_stats(self, mixin):
        """Test getting error statistics."""
        mixin.track_error(NetworkError("Test"))
        stats = mixin.get_error_stats()
        
        assert stats["total_errors"] == 1
        assert "errors_by_type" in stats


class TestWithGracefulDegradation:
    """Test with_graceful_degradation decorator."""
    
    @pytest.mark.asyncio
    async def test_success_case(self):
        """Test decorator when function succeeds."""
        @with_graceful_degradation(default_return="fallback")
        async def successful_function():
            return "success"
        
        result = await successful_function()
        assert result == "success"
    
    @pytest.mark.asyncio
    async def test_v8_exception_returns_default(self):
        """Test decorator returns default on V8ScannerException."""
        @with_graceful_degradation(default_return="fallback")
        async def failing_function():
            raise NetworkError("Test error")
        
        result = await failing_function()
        assert result == "fallback"
    
    @pytest.mark.asyncio
    async def test_standard_exception_returns_default(self):
        """Test decorator returns default on standard exception."""
        @with_graceful_degradation(default_return=[])
        async def failing_function():
            raise ValueError("Test error")
        
        result = await failing_function()
        assert result == []
    
    @pytest.mark.asyncio
    async def test_default_none(self):
        """Test decorator with None as default."""
        @with_graceful_degradation(default_return=None)
        async def failing_function():
            raise NetworkError("Test error")
        
        result = await failing_function()
        assert result is None


class TestErrorRecoveryIntegration:
    """Test ErrorRecoveryMixin integration scenarios."""
    
    @pytest.fixture
    def mixin(self):
        """Create ErrorRecoveryMixin instance."""
        return ErrorRecoveryMixin()
    
    @pytest.mark.asyncio
    async def test_recovery_workflow(self, mixin):
        """Test complete error recovery workflow."""
        # Save some partial results
        mixin.save_partial_result({"finding": 1})
        mixin.save_partial_result({"finding": 2})
        
        # Track an error
        mixin.track_error(NetworkError("Connection failed"))
        
        # Verify state
        assert len(mixin.get_partial_results()) == 2
        assert mixin.get_error_stats()["total_errors"] == 1
        assert mixin.get_error_stats()["recoverable_errors"] == 1
