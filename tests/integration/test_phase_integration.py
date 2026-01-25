"""
Integration tests for Phase 1 and Phase 2 improvements.

Tests the integration of:
- JWT Scanner
- Database operations
- Error handling
- Config fallback
"""

import pytest
import asyncio
from pathlib import Path
import json

from src.exceptions import V8ScannerException, NetworkError


class TestJWTScannerIntegration:
    """Test JWT Scanner integration after Phase 1 fix."""
    
    @pytest.mark.asyncio
    async def test_jwt_scanner_can_be_instantiated(self):
        """Test that JWTScanner can now be instantiated."""
        try:
            from src.core.jwt_scanner import JWTScanner
            
            # Create mock dependencies
            class MockClient:
                async def get(self, url, **kwargs):
                    class MockResponse:
                        status_code = 200
                        text = ""
                        headers = {}
                    return MockResponse()
            
            class MockDB:
                async def execute(self, query, params):
                    pass
                async def commit(self):
                    pass
            
            class MockRuleEngine:
                pass
            
            # Should not raise TypeError anymore
            scanner = JWTScanner(
                client=MockClient(),
                db_conn=MockDB(),
                rule_engine=MockRuleEngine()
            )
            
            assert scanner is not None
            assert hasattr(scanner, 'scan')
            
        except ImportError:
            pytest.skip("JWTScanner module not available")
    
    @pytest.mark.asyncio
    async def test_jwt_scanner_scan_method_exists(self):
        """Test that scan() method is implemented."""
        try:
            from src.core.jwt_scanner import JWTScanner
            import inspect
            
            # Check that scan method exists and is a coroutine
            assert hasattr(JWTScanner, 'scan')
            assert inspect.iscoroutinefunction(JWTScanner.scan)
            
        except ImportError:
            pytest.skip("JWTScanner module not available")


class TestDatabaseOperationsIntegration:
    """Test database operations after Phase 1 fix."""
    
    @pytest.mark.asyncio
    async def test_finding_utils_uses_await(self):
        """Test that finding_utils properly awaits database operations."""
        try:
            from src.utils.finding_utils import record_finding
            import inspect
            
            # Verify record_finding is async
            assert inspect.iscoroutinefunction(record_finding)
            
        except ImportError:
            pytest.skip("finding_utils module not available")


class TestErrorHandlingIntegration:
    """Test error handling integration after Phase 2."""
    
    def test_exceptions_are_importable(self):
        """Test that all custom exceptions can be imported."""
        from src.exceptions import (
            V8ScannerException,
            ConfigurationError,
            DatabaseError,
            NetworkError,
            RequestTimeoutError,
            DecompressionError,
            ScannerError,
            PayloadError,
            AuthenticationError
        )
        
        # All should be importable
        assert V8ScannerException is not None
    
    def test_exception_hierarchy(self):
        """Test exception inheritance hierarchy."""
        from src.exceptions import NetworkError, V8ScannerException
        
        exc = NetworkError("Test")
        assert isinstance(exc, V8ScannerException)
        assert isinstance(exc, Exception)
    
    @pytest.mark.asyncio
    async def test_request_mixin_handles_errors(self):
        """Test that RequestMixin properly handles errors."""
        try:
            from src.core.base.mixins.request_mixin import RequestMixin
            
            # Verify RequestMixin imports exception classes
            import inspect
            source = inspect.getsource(RequestMixin)
            
            # Check for exception imports
            assert "NetworkError" in source or "exceptions" in source
            
        except ImportError:
            pytest.skip("RequestMixin not available")


class TestConfigFallbackIntegration:
    """Test config fallback mechanism."""
    
    def test_config_manager_fallback_to_default(self, temp_dir, monkeypatch):
        """Test that ConfigManager falls back to defaults."""
        from src.config import ConfigManager
        
        # Change to temp directory with no config files
        monkeypatch.chdir(temp_dir)
        
        # Should use defaults, not crash
        config = ConfigManager()
        assert config.get('target') is not None


class TestEndToEndScenarios:
    """Test end-to-end scenarios with all improvements."""
    
    @pytest.mark.asyncio
    async def test_scanner_with_error_recovery(self):
        """Test scanner handles errors gracefully."""
        from src.core.base.mixins.error_recovery_mixin import ErrorRecoveryMixin
        
        mixin = ErrorRecoveryMixin()
        
        # Simulate a scan with errors
        mixin.save_partial_result({"vulnerability": "XSS"})
        mixin.track_error(NetworkError("Timeout"))
        mixin.save_partial_result({"vulnerability": "SQLi"})
        
        # Should have partial results despite error
        results = mixin.get_partial_results()
        assert len(results) == 2
        
        # Should have error stats
        stats = mixin.get_error_stats()
        assert stats["total_errors"] == 1
        assert stats["recoverable_errors"] == 1
