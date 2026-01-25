"""
Unit tests for the custom exceptions module.

Tests all custom exception classes and utility functions.
"""

import pytest
from src.exceptions import (
    V8ScannerException,
    ConfigurationError,
    DatabaseError,
    NetworkError,
    RequestTimeoutError,
    ConnectionError,
    DecompressionError,
    ScannerError,
    PayloadError,
    DetectionError,
    AuthenticationError,
    is_recoverable_error,
    log_exception
)


class TestV8ScannerException:
    """Test base V8ScannerException class."""
    
    def test_init_basic(self):
        """Test basic exception initialization."""
        exc = V8ScannerException("Test error")
        assert exc.message == "Test error"
        assert exc.recoverable is True
        assert exc.context == {}
    
    def test_init_with_context(self):
        """Test exception with context."""
        context = {"url": "https://test.com", "code": 500}
        exc = V8ScannerException("Test error", context=context)
        assert exc.context == context
    
    def test_str_representation(self):
        """Test string representation."""
        exc = V8ScannerException("Test error")
        assert "V8ScannerException: Test error" in str(exc)
    
    def test_str_with_context(self):
        """Test string representation with context."""
        exc = V8ScannerException("Test error", context={"url": "test.com"})
        assert "Context:" in str(exc)
        assert "test.com" in str(exc)


class TestConfigurationError:
    """Test ConfigurationError class."""
    
    def test_init_basic(self):
        """Test basic initialization."""
        exc = ConfigurationError("Invalid config")
        assert exc.message == "Invalid config"
        assert exc.recoverable is False  # Config errors are not recoverable
    
    def test_init_with_file(self):
        """Test initialization with config file."""
        exc = ConfigurationError("Invalid config", config_file="config.json")
        assert exc.context["config_file"] == "config.json"


class TestDatabaseError:
    """Test DatabaseError class."""
    
    def test_init_basic(self):
        """Test basic initialization."""
        exc = DatabaseError("Connection failed")
        assert exc.message == "Connection failed"
        assert exc.recoverable is True  # Database errors are recoverable by default
    
    def test_init_with_query(self):
        """Test initialization with query."""
        exc = DatabaseError("Query failed", query="SELECT * FROM users")
        assert exc.context["query"] == "SELECT * FROM users"
    
    def test_non_recoverable(self):
        """Test non-recoverable database error."""
        exc = DatabaseError("Fatal error", recoverable=False)
        assert exc.recoverable is False


class TestNetworkError:
    """Test NetworkError and its subclasses."""
    
    def test_network_error_basic(self):
        """Test basic NetworkError."""
        exc = NetworkError("Connection failed")
        assert exc.message == "Connection failed"
        assert exc.recoverable is True
    
    def test_network_error_with_url(self):
        """Test NetworkError with URL."""
        exc = NetworkError("Timeout", url="https://test.com")
        assert exc.context["url"] == "https://test.com"
    
    def test_network_error_with_status(self):
        """Test NetworkError with status code."""
        exc = NetworkError("Server error", status_code=500)
        assert exc.context["status_code"] == 500
    
    def test_request_timeout_error(self):
        """Test RequestTimeoutError."""
        exc = RequestTimeoutError("https://test.com", timeout=30.0)
        assert "timed out after 30.0s" in exc.message
        assert exc.timeout == 30.0
    
    def test_connection_error(self):
        """Test ConnectionError."""
        exc = ConnectionError("DNS failed", url="https://test.com")
        assert exc.message == "DNS failed"
    
    def test_decompression_error(self):
        """Test DecompressionError."""
        exc = DecompressionError("https://test.com", "header check")
        assert "Failed to decompress" in exc.message
        assert "header check" in exc.message


class TestScannerError:
    """Test ScannerError and its subclasses."""
    
    def test_scanner_error_basic(self):
        """Test basic ScannerError."""
        exc = ScannerError("Scan failed")
        assert exc.message == "Scan failed"
        assert exc.recoverable is True
    
    def test_scanner_error_with_name(self):
        """Test ScannerError with scanner name."""
        exc = ScannerError("Scan failed", scanner_name="SQLIScanner")
        assert exc.context["scanner"] == "SQLIScanner"
    
    def test_payload_error(self):
        """Test PayloadError."""
        exc = PayloadError("Invalid payload", payload="' OR 1=1--")
        assert exc.message == "Invalid payload"
        assert exc.context["payload"] == "' OR 1=1--"
    
    def test_payload_error_truncation(self):
        """Test PayloadError truncates long payloads."""
        long_payload = "A" * 200
        exc = PayloadError("Invalid", payload=long_payload)
        assert len(exc.context["payload"]) == 100
    
    def test_detection_error(self):
        """Test DetectionError."""
        exc = DetectionError("Detection failed")
        assert exc.message == "Detection failed"


class TestAuthenticationError:
    """Test AuthenticationError class."""
    
    def test_init_basic(self):
        """Test basic initialization."""
        exc = AuthenticationError("Session expired")
        assert exc.message == "Session expired"
        assert exc.recoverable is True
    
    def test_init_with_auth_type(self):
        """Test initialization with auth type."""
        exc = AuthenticationError("Token invalid", auth_type="JWT")
        assert exc.context["auth_type"] == "JWT"


class TestUtilityFunctions:
    """Test utility functions."""
    
    def test_is_recoverable_error_true(self):
        """Test is_recoverable_error returns True for recoverable errors."""
        exc = NetworkError("Test")
        assert is_recoverable_error(exc) is True
    
    def test_is_recoverable_error_false(self):
        """Test is_recoverable_error returns False for non-recoverable errors."""
        exc = ConfigurationError("Test")
        assert is_recoverable_error(exc) is False
    
    def test_is_recoverable_error_standard_exception(self):
        """Test is_recoverable_error with standard exceptions."""
        exc = ValueError("Test")
        assert is_recoverable_error(exc) is False
    
    def test_log_exception(self, caplog):
        """Test log_exception function."""
        exc = NetworkError("Test error", url="https://test.com")
        log_exception(exc, level="warning")
        
        # Check that error was logged
        assert any("NetworkError" in record.message for record in caplog.records)


class TestExceptionHierarchy:
    """Test exception inheritance hierarchy."""
    
    def test_config_error_is_v8_exception(self):
        """Test ConfigurationError inherits from V8ScannerException."""
        exc = ConfigurationError("Test")
        assert isinstance(exc, V8ScannerException)
    
    def test_network_error_is_v8_exception(self):
        """Test NetworkError inherits from V8ScannerException."""
        exc = NetworkError("Test")
        assert isinstance(exc, V8ScannerException)
    
    def test_timeout_is_network_error(self):
        """Test RequestTimeoutError inherits from NetworkError."""
        exc = RequestTimeoutError("https://test.com", 30.0)
        assert isinstance(exc, NetworkError)
        assert isinstance(exc, V8ScannerException)
    
    def test_payload_is_scanner_error(self):
        """Test PayloadError inherits from ScannerError."""
        exc = PayloadError("Test")
        assert isinstance(exc, ScannerError)
        assert isinstance(exc, V8ScannerException)
