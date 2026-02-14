"""
Security validation utilities.

Provides input validation functions to prevent injection attacks
in database queries, URLs, and log entries.
"""

import logging
import re
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# SQL keywords that indicate dangerous operations
DANGEROUS_SQL_KEYWORDS = {
    "DROP", "DELETE", "INSERT", "UPDATE", "ALTER", "CREATE",
    "TRUNCATE", "EXEC", "EXECUTE", "GRANT", "REVOKE",
    "UNION", "--", ";",
}

# Allowed SQL statement prefixes for read-only queries
SAFE_SQL_PREFIXES = {"SELECT", "EXPLAIN", "WITH", "PRAGMA"}


def validate_sql_statement(sql: str) -> bool:
    """
    Validate that a SQL statement is safe for execution.
    
    Only allows SELECT-type read-only queries.
    Rejects statements containing dangerous keywords or multiple statements.
    
    Args:
        sql: SQL statement to validate
        
    Returns:
        True if the statement appears safe, False otherwise
    """
    if not sql or not isinstance(sql, str):
        return False
    
    cleaned = sql.strip().upper()
    
    # Must start with a safe prefix
    if not any(cleaned.startswith(prefix) for prefix in SAFE_SQL_PREFIXES):
        logger.warning(f"SQL validation rejected: doesn't start with safe prefix")
        return False
    
    # Reject multiple statements (semicolons not at end)
    if ";" in sql.rstrip().rstrip(";"):
        logger.warning("SQL validation rejected: multiple statements detected")
        return False
    
    # Reject dangerous keywords (case-insensitive)
    words = set(re.findall(r'\b\w+\b', cleaned))
    dangerous_found = words & DANGEROUS_SQL_KEYWORDS
    if dangerous_found:
        logger.warning(f"SQL validation rejected: dangerous keywords found: {dangerous_found}")
        return False
    
    return True


def validate_url(url: str) -> bool:
    """
    Validate that a URL is well-formed and uses a safe scheme.
    
    Args:
        url: URL to validate
        
    Returns:
        True if URL is valid and safe
    """
    if not url or not isinstance(url, str):
        return False
    
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def sanitize_for_log(value: str, max_length: int = 200) -> str:
    """
    Sanitize a string for safe inclusion in log messages.
    
    Removes control characters and truncates to max_length.
    
    Args:
        value: String to sanitize
        max_length: Maximum output length
        
    Returns:
        Sanitized string safe for logging
    """
    if not value:
        return ""
    
    # Remove control characters (except newline and tab)
    sanitized = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', str(value))
    
    if len(sanitized) > max_length:
        sanitized = sanitized[:max_length] + "..."
    
    return sanitized
