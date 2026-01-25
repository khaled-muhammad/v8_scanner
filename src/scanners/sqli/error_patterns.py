"""
SQLi Error Patterns Library.

Comprehensive database error patterns for 85+ signatures.
Organized by database type for accurate DB fingerprinting.

Author: V-8 Security Research Team
"""

from typing import Dict, List, Tuple
import re


# =============================================================================
# MYSQL ERROR PATTERNS (20)
# =============================================================================

MYSQL_PATTERNS: List[str] = [
    # Generic MySQL
    r"you have an error in your sql syntax",
    r"warning.*mysql",
    r"mysql_.*\(",
    r"mysqli_.*\(",
    r"mysqlnd",
    r"mysql server version",
    
    # Specific errors
    r"unknown column '[^']*' in",
    r"table '[^']*' doesn't exist",
    r"column count doesn't match",
    r"duplicate entry '[^']*' for key",
    r"data truncated for column",
    r"out of range value for column",
    r"incorrect.*value.*for.*column",
    r"field list is ambiguous",
    
    # Functions
    r"sql syntax.*mysql",
    r"check the manual that corresponds to your mysql",
    r"mariadb server version",
    r"query failed",
    r"#\d+ - ",  # MySQL error number format
    r"unclosed quotation mark",
]

# =============================================================================
# POSTGRESQL ERROR PATTERNS (15)
# =============================================================================

POSTGRESQL_PATTERNS: List[str] = [
    # Generic PostgreSQL
    r"postgresql.*error",
    r"warning.*pg_",
    r"pg_.*\(",
    r"psql:",
    r"postgres",
    
    # Specific errors
    r"syntax error at or near",
    r"unterminated quoted string",
    r"invalid input syntax for",
    r"column \"[^\"]*\" does not exist",
    r"relation \"[^\"]*\" does not exist",
    r"permission denied for",
    r"division by zero",
    r"invalid byte sequence",
    r"current transaction is aborted",
    r"pgsql",
]

# =============================================================================
# MSSQL ERROR PATTERNS (15)
# =============================================================================

MSSQL_PATTERNS: List[str] = [
    # Generic MSSQL
    r"microsoft sql server",
    r"sql server.*error",
    r"driver.*sql server",
    r"odbc.*sql server",
    r"\[sql server\]",
    
    # Specific errors
    r"unclosed quotation mark after the character string",
    r"incorrect syntax near",
    r"the conversion of.*failed",
    r"invalid column name",
    r"invalid object name",
    r"line \d+: incorrect syntax",
    r"conversion failed when converting",
    r"arithmetic overflow error",
    r"must declare the scalar variable",
    r"procedure or function.*expects parameter",
]

# =============================================================================
# ORACLE ERROR PATTERNS (15)
# =============================================================================

ORACLE_PATTERNS: List[str] = [
    # Generic Oracle
    r"ora-\d{5}",
    r"oracle.*error",
    r"oracle.*driver",
    r"quoted string not properly terminated",
    
    # Specific errors
    r"missing expression",
    r"invalid identifier",
    r"table or view does not exist",
    r"not enough values",
    r"too many values",
    r"group function is not allowed",
    r"single-group group function",
    r"missing right parenthesis",
    r"missing left parenthesis",
    r"not a valid month",
    r"invalid number",
]

# =============================================================================
# SQLITE ERROR PATTERNS (10)
# =============================================================================

SQLITE_PATTERNS: List[str] = [
    # Generic SQLite
    r"sqlite.*error",
    r"sqlite3::SQLException",
    r"sqlite_",
    r"system\.data\.sqlite",
    
    # Specific errors
    r"unrecognized token",
    r"near \".*\": syntax error",
    r"no such table:",
    r"no such column:",
    r"unable to open database",
    r"database is locked",
]

# =============================================================================
# GENERIC SQL PATTERNS (10)
# =============================================================================

GENERIC_PATTERNS: List[str] = [
    r"sql syntax",
    r"sql error",
    r"syntax error",
    r"database error",
    r"db error",
    r"odbc error",
    r"jdbc error",
    r"sql command",
    r"query error",
    r"execute query",
    # PHP/FileSystem errors indicating injection success/instability
    r"failed to open stream",
    r"warning.*fopen",
    r"warning.*fpassthru",
    r"warning.*include",
    r"warning.*require",
    r"expects parameter \d+ to be resource",
]


# =============================================================================
# COMPILED PATTERNS (for performance)
# =============================================================================

def _compile_patterns(patterns: List[str]) -> List[re.Pattern]:
    """Compile patterns with case-insensitive flag."""
    return [re.compile(p, re.IGNORECASE) for p in patterns]


COMPILED_PATTERNS: Dict[str, List[re.Pattern]] = {
    "mysql": _compile_patterns(MYSQL_PATTERNS),
    "postgresql": _compile_patterns(POSTGRESQL_PATTERNS),
    "mssql": _compile_patterns(MSSQL_PATTERNS),
    "oracle": _compile_patterns(ORACLE_PATTERNS),
    "sqlite": _compile_patterns(SQLITE_PATTERNS),
    "generic": _compile_patterns(GENERIC_PATTERNS),
}


# =============================================================================
# API
# =============================================================================

def detect_sql_error(text: str, payload: str = "") -> Tuple[bool, str, str]:
    """
    Detect SQL error in text and identify database type.
    
    Args:
        text: Response text to analyze
        payload: Optional original payload to check for reflection FP
        
    Returns:
        Tuple of (is_error, database_type, matched_pattern)
    """
    text_lower = text.lower()
    
    # FP Check 1: Reflected Payload
    # If the payload contains the pattern, we might just be seeing our own reflection
    if payload and payload.lower() in text_lower:
        # This is a naive check; ideally we check if the match OVERLAPS with payload reflection
        pass

    # Check each database type
    for db_type, patterns in COMPILED_PATTERNS.items():
        for pattern in patterns:
            match = pattern.search(text_lower)
            if match:
                # FP Check 2: Match is part of the payload reflection?
                if payload:
                    payload_lower = payload.lower()
                    # If the matched string is literally part of our payload, ignore it
                    if match.group(0) in payload_lower:
                        continue
                        
                # FP Check 3: Contextual Analysis (HTML Tags)
                # If match is inside href="..." or src="..." or content="..."
                # We do a quick check around the match index
                start, end = match.span()
                context = text_lower[max(0, start-50):min(len(text_lower), end+50)]
                
                # Check for common tag attributes wrapping the match
                if any(x in context for x in ['href="', 'src="', 'content="', 'value="']):
                    # Likely inside an attribute -> False Positive
                    # Exception: If the error looks VERY specific (not generic "sql syntax")
                    if db_type != "generic":
                         # Still suspicious if it's inside a tag, but let's be strict
                         pass
                    
                    # Logically, real SQL errors are rarely inside tag attributes 
                    # unless it's a value reflection vulnerability properly triggered.
                    # But for now, we assume reflection = FP for error based scanning.
                    
                    # Verify if the match is strictly inside the attribute
                    # This implies we see an opening quote before and maybe no closing quote yet?
                    # A robust parser is expensive, heuristic:
                    # If we see `href="...MATCH` it's likely a reflection.
                    continue

                return True, db_type, pattern.pattern
    
    return False, "", ""


def get_all_patterns() -> List[str]:
    """Get all error patterns as strings."""
    all_patterns = []
    all_patterns.extend(MYSQL_PATTERNS)
    all_patterns.extend(POSTGRESQL_PATTERNS)
    all_patterns.extend(MSSQL_PATTERNS)
    all_patterns.extend(ORACLE_PATTERNS)
    all_patterns.extend(SQLITE_PATTERNS)
    all_patterns.extend(GENERIC_PATTERNS)
    return all_patterns


def get_pattern_count() -> int:
    """Get total number of error patterns."""
    return len(get_all_patterns())


def get_patterns_for_database(db_type: str) -> List[str]:
    """Get patterns for a specific database type."""
    patterns_map = {
        "mysql": MYSQL_PATTERNS,
        "postgresql": POSTGRESQL_PATTERNS,
        "mssql": MSSQL_PATTERNS,
        "oracle": ORACLE_PATTERNS,
        "sqlite": SQLITE_PATTERNS,
        "generic": GENERIC_PATTERNS,
    }
    return patterns_map.get(db_type.lower(), GENERIC_PATTERNS)


__all__ = [
    'MYSQL_PATTERNS',
    'POSTGRESQL_PATTERNS',
    'MSSQL_PATTERNS',
    'ORACLE_PATTERNS',
    'SQLITE_PATTERNS',
    'GENERIC_PATTERNS',
    'COMPILED_PATTERNS',
    'detect_sql_error',
    'get_all_patterns',
    'get_pattern_count',
    'get_patterns_for_database',
]
