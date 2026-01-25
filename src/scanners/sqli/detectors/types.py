"""
SQLi Detection Types and Constants.
"""
from typing import Dict, Any, List, Optional
from datetime import datetime
from enum import Enum

class SQLiTechnique(Enum):
    """SQLi detection techniques."""
    ERROR_BASED = "error_based"
    BOOLEAN_BASED = "boolean_based"
    TIME_BASED = "time_based"
    UNION_BASED = "union_based"
    STACKED_QUERIES = "stacked_queries"
    OUT_OF_BAND = "out_of_band"

class DatabaseType(Enum):
    """Supported database types."""
    MYSQL = "mysql"
    POSTGRES = "postgres"
    MSSQL = "mssql"
    ORACLE = "oracle"
    SQLITE = "sqlite"
    GENERIC = "generic"

class SQLiDetectionResult:
    """Class to represent SQL injection detection results."""

    def __init__(self, is_vulnerable: bool = False):
        self.is_vulnerable = is_vulnerable
        self.technique: Optional[SQLiTechnique] = None
        self.db_type: Optional[DatabaseType] = None
        self.confidence = 0
        self.evidence: List[str] = []
        self.payload: Optional[str] = None
        self.parameter: Optional[str] = None
        self.time_based_delay = 0
        self.response_diff = {}
        self.boolean_condition = False
        self.extracted_data: Optional[str] = None
        self.severity = "Medium"
        self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_vulnerable": self.is_vulnerable,
            "technique": self.technique.name if self.technique else None,
            "db_type": self.db_type.name if self.db_type else None,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "payload": self.payload,
            "parameter": self.parameter,
            "time_based_delay": self.time_based_delay,
            "response_diff": self.response_diff,
            "boolean_condition": self.boolean_condition,
            "extracted_data": self.extracted_data,
            "severity": self.severity,
            "timestamp": self.timestamp,
        }

# Huge list of error patterns extracted from detector.py
ERROR_PATTERNS = [
    # MySQL errors
    r"sql syntax.*mysql",
    r"warning.*mysql_",
    r"valid mysql result",
    r"check the manual that corresponds to your mysql server version",
    r"mysqlclient\.",
    r"com\.mysql\.jdbc\.exceptions",
    r"you have an error in your sql syntax",
    r"supplied argument is not a valid mysql",
    r"mysql_fetch",
    r"mysql_num_rows",
    r"mysql_query\(\)",
    r"unknown column",
    # MSSQL errors
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"odbc sql server driver",
    r"microsoft ole db provider for odbc drivers",
    r"invalid column",
    r"conversion failed",
    r"invalid object name",
    r"must declare the scalar variable",
    # PostgreSQL errors
    r"postgresql.*error",
    r"pg_query\(\): query failed",
    r"unterminated quoted string",
    r"syntax error at or near",
    # SQLite errors
    r"sqlite/jdbcdriver",
    r"sqlite.*error",
    r"unable to open database file",
    # Generic database errors
    r"sqlstate",
    r"syntax error",
    r"fatal error",
    r"unexpected end of sql command",
    r"mariadb",
    r"column.*not found",
    r"table.*doesn't exist",
    r"ambiguous column name",
    r"db2 sql error:",
    r"database error",
    r"query failed",
    r"sql error",
    r"ora-\d{5}",  # Oracle errors
    r"error in your sql",
    r"sql command not properly ended",
    r"invalid query",
    r"error executing query",
    r"database query error",
]

DETECTION_THRESHOLDS = {
    "error_based": 45,
    "boolean_based": 70,
    "time_based": 50,
    "union_based": 65,
}
