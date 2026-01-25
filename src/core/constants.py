"""
Constants - Named constants to replace magic numbers.

Centralizes all configuration constants for consistency and maintainability.
No more magic numbers scattered across the codebase.

Author: V-8 Security Research Team
"""

from enum import Enum, IntEnum


# =============================================================================
# TIMEOUTS (seconds)
# =============================================================================

class Timeout:
    """Request timeout constants."""
    DEFAULT = 10.0
    QUICK = 5.0
    SLOW = 30.0
    SMUGGLING = 15.0
    BLIND_SQLI = 15.0
    OOB_CALLBACK = 60.0
    WAF_PROBE = 5.0


# =============================================================================
# RETRY CONFIGURATION
# =============================================================================

class Retry:
    """Retry configuration constants."""
    MAX_RETRIES = 3
    BASE_DELAY = 2.0  # seconds
    MAX_DELAY = 60.0  # seconds
    BACKOFF_MULTIPLIER = 2.0
    JITTER_RANGE = 0.5  # ±50%


# =============================================================================
# RATE LIMITING
# =============================================================================

class RateLimit:
    """Rate limiting constants."""
    DEFAULT_RPS = 10  # requests per second
    AGGRESSIVE_RPS = 50
    STEALTH_RPS = 2
    BURST_SIZE = 5
    MIN_DELAY = 0.1  # seconds between requests


# =============================================================================
# CONTENT LIMITS
# =============================================================================

class ContentLimit:
    """Content size limits."""
    MAX_RESPONSE_BODY = 10 * 1024 * 1024  # 10MB
    MAX_BODY_ANALYSIS = 10 * 1024  # 10KB for pattern matching
    MAX_URL_LENGTH = 8192
    MAX_HEADER_SIZE = 16 * 1024  # 16KB
    MAX_COOKIE_SIZE = 4 * 1024  # 4KB


# =============================================================================
# SCAN LIMITS  
# =============================================================================

class ScanLimit:
    """Scan limits to prevent runaway scans."""
    MAX_URLS_PER_SCAN = 1000
    MAX_PARAMS_PER_URL = 50
    MAX_PAYLOADS_PER_PARAM = 100
    MAX_VULNERABILITIES = 500
    MAX_ERRORS = 100
    MAX_SCAN_DURATION = 3600  # 1 hour
    MAX_CRAWL_DEPTH = 5


# =============================================================================
# DETECTION THRESHOLDS
# =============================================================================

class Threshold:
    """Detection thresholds."""
    # Time-based SQLi
    SQLI_DELAY_MIN = 5.0  # seconds
    SQLI_DELAY_VARIANCE = 1.0  # acceptable variance
    
    # Smuggling
    SMUGGLING_TIMING_DIFF = 5.0  # seconds
    
    # WAF Detection
    WAF_CONFIDENCE_MIN = 0.25
    WAF_CONFIDENCE_HIGH = 0.75
    
    # XSS
    XSS_REFLECTION_MIN_LENGTH = 5
    
    # General
    VULNERABILITY_CONFIDENCE_MIN = 0.5  # 50%


# =============================================================================
# PAYLOAD LIMITS
# =============================================================================

class PayloadLimit:
    """Payload generation limits."""
    MAX_MUTATIONS = 50
    MAX_DEPTH = 10
    DEFAULT_DEPTH = 5
    MAX_WORDLIST_SIZE = 10000
    JWT_SECRETS_DEFAULT = 200


# =============================================================================
# HTTP STATUS CODES (semantic names)
# =============================================================================

class HttpStatus(IntEnum):
    """HTTP status codes with semantic names."""
    OK = 200
    CREATED = 201
    NO_CONTENT = 204
    MOVED_PERMANENTLY = 301
    FOUND = 302
    NOT_MODIFIED = 304
    BAD_REQUEST = 400
    UNAUTHORIZED = 401
    FORBIDDEN = 403
    NOT_FOUND = 404
    METHOD_NOT_ALLOWED = 405
    NOT_ACCEPTABLE = 406  # Often ModSecurity
    TOO_MANY_REQUESTS = 429
    INTERNAL_ERROR = 500
    BAD_GATEWAY = 502
    SERVICE_UNAVAILABLE = 503
    GATEWAY_TIMEOUT = 504


# =============================================================================
# SEVERITY LEVELS
# =============================================================================

class SeverityScore(IntEnum):
    """Numeric severity scores for sorting."""
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0


# =============================================================================
# EVASION DEPTHS
# =============================================================================

class EvasionDepth:
    """Evasion depth levels by WAF type."""
    NO_WAF = 2
    LIGHT_WAF = 4
    MODERATE_WAF = 6
    AGGRESSIVE_WAF = 8
    CLOUDFLARE = 7
    AKAMAI = 6
    IMPERVA = 5
    MODSECURITY = 4


# =============================================================================
# TIMING JITTER
# =============================================================================

class TimingJitter:
    """Timing jitter values by WAF type (seconds)."""
    NO_WAF = 0.3
    LIGHT_WAF = 0.5
    MODERATE_WAF = 1.0
    CLOUDFLARE = 2.0
    AKAMAI = 1.5
    DEFAULT = 1.0


# =============================================================================
# BUFFER SIZES
# =============================================================================

class BufferSize:
    """Buffer sizes for I/O operations."""
    SOCKET_RECV = 4096
    FILE_READ = 8192
    STREAM_CHUNK = 1024


# =============================================================================
# EXPORT ALL
# =============================================================================

__all__ = [
    'Timeout',
    'Retry',
    'RateLimit',
    'ContentLimit',
    'ScanLimit',
    'Threshold',
    'PayloadLimit',
    'HttpStatus',
    'SeverityScore',
    'EvasionDepth',
    'TimingJitter',
    'BufferSize',
]
