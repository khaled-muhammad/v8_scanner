"""
V8 Scanner Custom Exceptions.

This module provides a unified exception hierarchy for better error handling
and recovery throughout the scanner.

Exception Hierarchy:
    V8ScannerException (Base)
    ├── ConfigurationError
    ├── DatabaseError
    ├── NetworkError
    │   ├── RequestTimeoutError
    │   ├── ConnectionError
    │   └── DecompressionError
    ├── ScannerError
    │   ├── PayloadError
    │   └── DetectionError
    └── AuthenticationError
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


class V8ScannerException(Exception):
    """
    Base exception for all V8 Scanner errors.
    
    Attributes:
        message: Error message
        recoverable: Whether the error can be recovered from
        context: Additional context about the error
    """
    
    def __init__(
        self, 
        message: str, 
        recoverable: bool = True,
        context: Optional[dict] = None
    ):
        """
        Initialize exception.
        
        Args:
            message: Error message
            recoverable: Whether error can be recovered
            context: Additional context dict
        """
        self.message = message
        self.recoverable = recoverable
        self.context = context or {}
        super().__init__(self.message)
    
    def __str__(self):
        context_str = f" | Context: {self.context}" if self.context else ""
        return f"{self.__class__.__name__}: {self.message}{context_str}"


class ConfigurationError(V8ScannerException):
    """
    Configuration related errors.
    
    Examples:
        - Invalid config.json
        - Missing required settings
        - Invalid setting values
    """
    
    def __init__(self, message: str, config_file: Optional[str] = None):
        context = {"config_file": config_file} if config_file else {}
        super().__init__(message, recoverable=False, context=context)


class DatabaseError(V8ScannerException):
    """
    Database operation errors.
    
    Examples:
        - Connection failures
        - Query errors
        - Transaction failures
    """
    
    def __init__(
        self, 
        message: str, 
        query: Optional[str] = None,
        recoverable: bool = True
    ):
        context = {"query": query} if query else {}
        super().__init__(message, recoverable=recoverable, context=context)


class NetworkError(V8ScannerException):
    """
    Network/HTTP request errors.
    
    Examples:
        - Connection timeouts
        - DNS failures
        - SSL errors
    """
    
    def __init__(
        self, 
        message: str, 
        url: Optional[str] = None,
        status_code: Optional[int] = None
    ):
        context = {}
        if url:
            context["url"] = url
        if status_code:
            context["status_code"] = status_code
        super().__init__(message, recoverable=True, context=context)


class RequestTimeoutError(NetworkError):
    """Request timeout errors."""
    
    def __init__(self, url: str, timeout: float):
        super().__init__(
            f"Request timed out after {timeout}s",
            url=url
        )
        self.timeout = timeout


class ConnectionError(NetworkError):
    """Connection errors (DNS, SSL, etc)."""
    pass


class DecompressionError(NetworkError):
    """Response decompression errors."""
    
    def __init__(self, url: str, error_detail: str):
        super().__init__(
            f"Failed to decompress response: {error_detail}",
            url=url
        )


class ScannerError(V8ScannerException):
    """
    Scanner-specific errors.
    
    Examples:
        - Invalid payloads
        - Detection failures
        - Scanner initialization errors
    """
    
    def __init__(
        self, 
        message: str, 
        scanner_name: Optional[str] = None,
        recoverable: bool = True
    ):
        context = {"scanner": scanner_name} if scanner_name else {}
        super().__init__(message, recoverable=recoverable, context=context)


class PayloadError(ScannerError):
    """Payload generation or execution errors."""
    
    def __init__(self, message: str, payload: Optional[str] = None):
        super().__init__(message, recoverable=True)
        if payload:
            self.context["payload"] = payload[:100]  # Truncate long payloads


class DetectionError(ScannerError):
    """Vulnerability detection errors."""
    pass


class AuthenticationError(V8ScannerException):
    """
    Authentication/authorization errors.
    
    Examples:
        - Session expiration
        - Invalid credentials
        - Token refresh failures
    """
    
    def __init__(self, message: str, auth_type: Optional[str] = None):
        context = {"auth_type": auth_type} if auth_type else {}
        super().__init__(message, recoverable=True, context=context)


# Utility functions for error handling

def is_recoverable_error(error: Exception) -> bool:
    """
    Check if an error is recoverable.
    
    Args:
        error: Exception to check
        
    Returns:
        True if error can be recovered from
    """
    if isinstance(error, V8ScannerException):
        return error.recoverable
    
    # Default: most errors are not recoverable unless explicitly handled
    return False


def log_exception(error: Exception, level: str = "error") -> None:
    """
    Log exception with appropriate level and context.
    
    Args:
        error: Exception to log
        level: Log level (debug, info, warning, error, critical)
    """
    log_func = getattr(logger, level.lower(), logger.error)
    
    if isinstance(error, V8ScannerException):
        log_func(
            f"{error.__class__.__name__}: {error.message}",
            extra={"context": error.context, "recoverable": error.recoverable}
        )
    else:
        log_func(f"{error.__class__.__name__}: {str(error)}")
