"""
Smart Exception Handling - Response Classifier.

Intelligently classifies HTTP responses to differentiate:
- WAF blocks
- Rate limiting
- Server errors
- Network issues
- Normal responses

This enables smarter retry logic and better reporting.

Author: V-8 Security Research Team
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class ResponseType(Enum):
    """Classification of HTTP response."""
    SUCCESS = "success"              # 2xx - Normal response
    REDIRECT = "redirect"            # 3xx - Redirect
    CLIENT_ERROR = "client_error"    # 4xx (non-security)
    WAF_BLOCK = "waf_block"          # WAF/Security block
    RATE_LIMIT = "rate_limit"        # Rate limiting (429)
    AUTH_REQUIRED = "auth_required"  # 401/403 auth
    NOT_FOUND = "not_found"          # 404
    SERVER_ERROR = "server_error"    # 5xx
    TIMEOUT = "timeout"              # Request timeout
    CONNECTION_ERROR = "conn_error"  # Network issue
    SSL_ERROR = "ssl_error"          # Certificate issue
    CAPTCHA = "captcha"              # CAPTCHA challenge
    JS_CHALLENGE = "js_challenge"    # JavaScript challenge
    UNKNOWN = "unknown"


@dataclass
class ClassifiedResponse:
    """Result of response classification."""
    response_type: ResponseType
    status_code: int
    confidence: float  # 0.0 - 1.0
    should_retry: bool
    retry_after: Optional[float] = None  # Seconds to wait
    reason: str = ""
    waf_vendor: Optional[str] = None
    evidence: List[str] = field(default_factory=list)


@dataclass 
class RetryStrategy:
    """Retry strategy based on response type."""
    should_retry: bool
    max_retries: int
    base_delay: float  # Seconds
    backoff_multiplier: float  # Exponential backoff
    jitter: float  # Random jitter range


class ResponseClassifier:
    """
    Intelligently classifies HTTP responses.
    
    Differentiates between:
    - WAF blocks (need different payload)
    - Rate limits (need to slow down)
    - Server errors (retry later)
    - Network issues (check connection)
    """
    
    # Status code to base type mapping
    STATUS_MAP: Dict[int, ResponseType] = {
        200: ResponseType.SUCCESS,
        201: ResponseType.SUCCESS,
        204: ResponseType.SUCCESS,
        301: ResponseType.REDIRECT,
        302: ResponseType.REDIRECT,
        304: ResponseType.SUCCESS,
        400: ResponseType.CLIENT_ERROR,
        401: ResponseType.AUTH_REQUIRED,
        403: ResponseType.AUTH_REQUIRED,  # Only upgrade to WAF_BLOCK when body matches a WAF signature
        404: ResponseType.NOT_FOUND,
        405: ResponseType.CLIENT_ERROR,
        406: ResponseType.WAF_BLOCK,  # ModSecurity often returns this
        429: ResponseType.RATE_LIMIT,
        500: ResponseType.SERVER_ERROR,
        502: ResponseType.SERVER_ERROR,
        503: ResponseType.SERVER_ERROR,
        504: ResponseType.TIMEOUT,
    }
    
    # WAF block body patterns
    WAF_PATTERNS = [
        (r"access denied", "Generic WAF"),
        (r"request blocked", "Generic WAF"),
        (r"security violation", "Generic WAF"),
        (r"web application firewall", "Generic WAF"),
        (r"attention required.*cloudflare", "Cloudflare"),
        (r"ray id:", "Cloudflare"),
        (r"error 1...", "Cloudflare"),
        (r"akamai ghost", "Akamai"),
        (r"reference #", "Akamai"),
        (r"incapsula", "Imperva"),
        (r"request unsuccessful.*incapsula", "Imperva"),
        (r"sucuri", "Sucuri"),
        (r"wordfence", "Wordfence"),
        (r"modsecurity", "ModSecurity"),
        (r"mod_security", "ModSecurity"),
    ]
    
    # Rate limit patterns
    RATE_LIMIT_PATTERNS = [
        r"rate limit",
        r"too many requests",
        r"slow down",
        r"quota exceeded",
        r"request limit",
        r"throttl",
    ]
    
    # CAPTCHA patterns
    CAPTCHA_PATTERNS = [
        r"captcha",
        r"recaptcha",
        r"hcaptcha",
        r"g-recaptcha",
        r"cf-turnstile",
        r"are you human",
        r"verify you'?re human",
    ]
    
    # JS Challenge patterns
    JS_CHALLENGE_PATTERNS = [
        r"checking your browser",
        r"please wait",
        r"ddos protection",
        r"enable javascript",
        r"javascript is required",
        r"browser verification",
    ]
    
    # Retry strategies per response type
    RETRY_STRATEGIES: Dict[ResponseType, RetryStrategy] = {
        ResponseType.SUCCESS: RetryStrategy(False, 0, 0, 1, 0),
        ResponseType.REDIRECT: RetryStrategy(False, 0, 0, 1, 0),
        ResponseType.CLIENT_ERROR: RetryStrategy(False, 0, 0, 1, 0),
        ResponseType.WAF_BLOCK: RetryStrategy(True, 3, 2.0, 1.5, 0.5),
        ResponseType.RATE_LIMIT: RetryStrategy(True, 5, 5.0, 2.0, 1.0),
        ResponseType.AUTH_REQUIRED: RetryStrategy(False, 0, 0, 1, 0),
        ResponseType.NOT_FOUND: RetryStrategy(False, 0, 0, 1, 0),
        ResponseType.SERVER_ERROR: RetryStrategy(True, 3, 3.0, 2.0, 0.5),
        ResponseType.TIMEOUT: RetryStrategy(True, 2, 5.0, 1.5, 0.5),
        ResponseType.CONNECTION_ERROR: RetryStrategy(True, 3, 2.0, 2.0, 0.5),
        ResponseType.SSL_ERROR: RetryStrategy(False, 0, 0, 1, 0),
        ResponseType.CAPTCHA: RetryStrategy(True, 2, 10.0, 1.0, 2.0),
        ResponseType.JS_CHALLENGE: RetryStrategy(True, 2, 5.0, 1.0, 1.0),
        ResponseType.UNKNOWN: RetryStrategy(True, 1, 2.0, 1.0, 0.5),
    }
    
    def __init__(self):
        """Initialize the classifier."""
        self._compile_patterns()
    
    def _compile_patterns(self):
        """Pre-compile regex patterns."""
        self._waf_regex = [(re.compile(p, re.I), v) for p, v in self.WAF_PATTERNS]
        self._rate_regex = [re.compile(p, re.I) for p in self.RATE_LIMIT_PATTERNS]
        self._captcha_regex = [re.compile(p, re.I) for p in self.CAPTCHA_PATTERNS]
        self._js_regex = [re.compile(p, re.I) for p in self.JS_CHALLENGE_PATTERNS]
    
    def classify(
        self,
        status_code: int,
        body: str = "",
        headers: Optional[Dict[str, str]] = None,
        error: Optional[Exception] = None
    ) -> ClassifiedResponse:
        """
        Classify an HTTP response.
        
        Args:
            status_code: HTTP status code (0 if error)
            body: Response body
            headers: Response headers
            error: Exception if request failed
            
        Returns:
            ClassifiedResponse with type and retry strategy
        """
        headers = headers or {}
        evidence = []
        
        # Handle exceptions first
        if error:
            return self._classify_error(error)
        
        # Start with status code classification
        response_type = self.STATUS_MAP.get(status_code, ResponseType.UNKNOWN)
        confidence = 0.6
        waf_vendor = None
        
        # Deep analysis for ambiguous codes
        body_lower = body.lower()[:10000]  # First 10KB
        
        # Check for WAF blocks (403, 406, sometimes 200)
        if status_code in (403, 406, 503) or (status_code == 200 and len(body) < 5000):
            for pattern, vendor in self._waf_regex:
                if pattern.search(body_lower):
                    response_type = ResponseType.WAF_BLOCK
                    waf_vendor = vendor
                    confidence = 0.9
                    evidence.append(f"WAF pattern: {pattern.pattern}")
                    break
        
        # Check for rate limiting (only on 429 or short error bodies)
        if status_code == 429 or (status_code >= 400 and any(p.search(body_lower) for p in self._rate_regex)):
            response_type = ResponseType.RATE_LIMIT
            confidence = 0.95
            evidence.append("Rate limit pattern detected")
            
            # Parse Retry-After header (actual value used later in the method)
            ra_header = headers.get("retry-after", headers.get("Retry-After"))
            if ra_header:
                try:
                    evidence.append(f"Retry-After: {float(ra_header)}s")
                except ValueError:
                    pass
        
        # Check for CAPTCHA (skip full normal 200 OK pages)
        if status_code in (403, 429, 503) or (status_code == 200 and len(body) < 8000):
            if any(p.search(body_lower) for p in self._captcha_regex):
                response_type = ResponseType.CAPTCHA
                confidence = 0.85
                evidence.append("CAPTCHA challenge detected")
        
        # Check for JS challenge (skip full normal 200 OK SPA pages)
        if status_code in (403, 429, 503) or (status_code == 200 and len(body) < 8000):
            if any(p.search(body_lower) for p in self._js_regex):
                response_type = ResponseType.JS_CHALLENGE
                confidence = 0.85
                evidence.append("JavaScript challenge detected")
        
        # Get retry strategy
        strategy = self.RETRY_STRATEGIES.get(response_type, self.RETRY_STRATEGIES[ResponseType.UNKNOWN])
        
        # Parse Retry-After if present
        retry_after = None
        if "retry-after" in {k.lower() for k in headers}:
            try:
                for k, v in headers.items():
                    if k.lower() == "retry-after":
                        retry_after = float(v)
                        break
            except ValueError:
                pass
        
        return ClassifiedResponse(
            response_type=response_type,
            status_code=status_code,
            confidence=confidence,
            should_retry=strategy.should_retry,
            retry_after=retry_after,
            reason=self._get_reason(response_type),
            waf_vendor=waf_vendor,
            evidence=evidence,
        )
    
    def _classify_error(self, error: Exception) -> ClassifiedResponse:
        """Classify an exception."""
        error_str = str(error).lower()
        error_type = type(error).__name__
        
        # Connection errors
        if "connection" in error_str or "connect" in error_type.lower():
            return ClassifiedResponse(
                response_type=ResponseType.CONNECTION_ERROR,
                status_code=0,
                confidence=0.9,
                should_retry=True,
                reason="Connection failed",
                evidence=[f"Error: {error_type}"],
            )
        
        # Timeout
        if "timeout" in error_str or "timed out" in error_str:
            return ClassifiedResponse(
                response_type=ResponseType.TIMEOUT,
                status_code=0,
                confidence=0.9,
                should_retry=True,
                reason="Request timed out",
                evidence=[f"Error: {error_type}"],
            )
        
        # SSL errors
        if "ssl" in error_str or "certificate" in error_str:
            return ClassifiedResponse(
                response_type=ResponseType.SSL_ERROR,
                status_code=0,
                confidence=0.9,
                should_retry=False,
                reason="SSL/TLS error",
                evidence=[f"Error: {error_type}"],
            )
        
        # Unknown error
        return ClassifiedResponse(
            response_type=ResponseType.UNKNOWN,
            status_code=0,
            confidence=0.5,
            should_retry=True,
            reason=f"Unknown error: {error_type}",
            evidence=[str(error)[:200]],
        )
    
    def _get_reason(self, response_type: ResponseType) -> str:
        """Get human-readable reason for response type."""
        reasons = {
            ResponseType.SUCCESS: "Request succeeded",
            ResponseType.REDIRECT: "Redirect response",
            ResponseType.CLIENT_ERROR: "Client error",
            ResponseType.WAF_BLOCK: "Blocked by WAF",
            ResponseType.RATE_LIMIT: "Rate limited",
            ResponseType.AUTH_REQUIRED: "Authentication required",
            ResponseType.NOT_FOUND: "Resource not found",
            ResponseType.SERVER_ERROR: "Server error",
            ResponseType.TIMEOUT: "Request timed out",
            ResponseType.CONNECTION_ERROR: "Connection failed",
            ResponseType.SSL_ERROR: "SSL/TLS error",
            ResponseType.CAPTCHA: "CAPTCHA required",
            ResponseType.JS_CHALLENGE: "JavaScript challenge",
            ResponseType.UNKNOWN: "Unknown response",
        }
        return reasons.get(response_type, "Unknown")
    
    def get_retry_delay(self, response_type: ResponseType, attempt: int) -> float:
        """Calculate retry delay with exponential backoff."""
        import secrets
        
        strategy = self.RETRY_STRATEGIES.get(response_type, self.RETRY_STRATEGIES[ResponseType.UNKNOWN])
        
        if not strategy.should_retry or attempt >= strategy.max_retries:
            return 0.0
        
        # Exponential backoff with jitter
        delay = strategy.base_delay * (strategy.backoff_multiplier ** attempt)
        jitter = (secrets.randbelow(1000) / 1000.0) * strategy.jitter * 2 - strategy.jitter
        
        return max(0.1, delay + jitter)
    
    def should_retry(self, response_type: ResponseType, attempt: int) -> bool:
        """Check if request should be retried."""
        strategy = self.RETRY_STRATEGIES.get(response_type, self.RETRY_STRATEGIES[ResponseType.UNKNOWN])
        return strategy.should_retry and attempt < strategy.max_retries


# Singleton
_classifier: Optional[ResponseClassifier] = None


def get_response_classifier() -> ResponseClassifier:
    """Get or create response classifier singleton."""
    global _classifier
    if _classifier is None:
        _classifier = ResponseClassifier()
    return _classifier


__all__ = [
    'ResponseType',
    'ClassifiedResponse',
    'RetryStrategy',
    'ResponseClassifier',
    'get_response_classifier',
]
