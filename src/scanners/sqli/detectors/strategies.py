"""
SQLi Detection Strategies.
Core algorithms for detecting different types of SQL Injection.
"""
import re
from typing import List, Optional, Tuple, Any
from datetime import datetime
from ..payloads import SQLiTechnique, DatabaseType
from .types import ERROR_PATTERNS
from .analyzer import ResponseAnalyzer

class DetectionStrategies:
    """Core detection logic for SQLi techniques."""
    
    @staticmethod
    def detect_error_based(response_text: str) -> Tuple[bool, int, List[str], Optional[str]]:
        """
        Detect error-based SQLi.
        Returns: (detected, confidence, evidence, db_type)
        """
        detected = False
        confidence = 0
        evidence = []
        db_type = None

        # Check regular error patterns
        for pattern in ERROR_PATTERNS:
            if re.search(pattern, response_text, re.IGNORECASE):
                detected = True
                confidence = 75
                evidence.append(f"SQL error pattern: {pattern}")
                
                # Check for specific DB type in error
                if "mysql" in pattern: db_type = DatabaseType.MYSQL
                elif "sql server" in pattern or "odbc" in pattern: db_type = DatabaseType.MSSQL
                elif "postgres" in pattern: db_type = DatabaseType.POSTGRES
                elif "oracle" in pattern: db_type = DatabaseType.ORACLE
                elif "sqlite" in pattern: db_type = DatabaseType.SQLITE
                
                break
        
        return detected, confidence, evidence, db_type

    @staticmethod
    def detect_time_based(
        start_time: datetime,
        elapsed: float,
        expected_delay: float = 0,
        threshold: float = 3.0
    ) -> Tuple[bool, int, List[str]]:
        """Detect time-based SQLi."""
        if expected_delay and elapsed >= expected_delay:
            return True, 80, [f"Time delay: {elapsed:.2f}s vs expected {expected_delay}s"]
        elif elapsed >= threshold:
            return True, 50, [f"Significant delay: {elapsed:.2f}s"]
        
        return False, 0, []

    @staticmethod
    def detect_boolean_based(
        response_sig: dict,
        opposite_sig: dict,
        baseline_sig: dict
    ) -> Tuple[bool, int, List[str]]:
        """Detect boolean-based SQLi via signature comparison."""
        diff_res_opp = ResponseAnalyzer.compare_signatures(response_sig, opposite_sig)
        diff_res_base = ResponseAnalyzer.compare_signatures(response_sig, baseline_sig)
        diff_opp_base = ResponseAnalyzer.compare_signatures(opposite_sig, baseline_sig)
        
        # If response differs from opposite significantly, and at least one differs from baseline
        if diff_res_opp >= 0.15 and (diff_res_base >= 0.1 or diff_opp_base >= 0.1):
            return True, 70, ["Boolean condition differentiation"]
            
        return False, 0, []

    @staticmethod
    def detect_union_based(response_text: str) -> Tuple[bool, int, List[str], Optional[str]]:
        """Detect UNION-based SQLi."""
        detected = False
        confidence = 0
        evidence = []
        extracted_data = None

        # Column enumeration
        column_pattern = re.compile(r"\b(\d+),\s*(\d+)(?:,\s*(\d+))*\b")
        matches = column_pattern.findall(response_text)
        if matches:
            detected = True
            confidence = 85
            evidence.append(f"Union column enumeration: {matches[0]}")
            extracted_data = str(matches[0])

        # DB Info leakage
        info_patterns = [
            (r"MySQL v(\d+\.\d+\.\d+)", "MySQL version"),
            (r"PostgreSQL v(\d+\.\d+)", "PostgreSQL version"),
            (r"SQL Server v(\d+\.\d+)", "SQL Server version"),
            (r"ORACLE v(\d+\.\d+)", "Oracle version"),
            (r"root@([\w\-\.]+)", "MySQL user"),
            (r"dbo\.([\w\-\.]+)", "SQL Server schema"),
            (r"information_schema", "Database schema"),
        ]
        
        for pattern, desc in info_patterns:
            match = re.search(pattern, response_text, re.IGNORECASE)
            if match:
                detected = True
                confidence = 90
                evidence.append(f"{desc} disclosure: {match.group(0)}")
                if not extracted_data:
                    extracted_data = match.group(0)
                    
        return detected, confidence, evidence, extracted_data

    @staticmethod
    def extract_delay_from_payload(payload: str) -> Optional[float]:
        """Extract expected delay time from a time-based payload."""
        time_patterns = [
            (r"SLEEP\s*\(\s*(\d+)\s*\)", 1.0),
            (r"BENCHMARK\s*\(\s*(\d+)\s*,", 0.00001),
            (r"pg_sleep\s*\(\s*(\d+)\s*\)", 1.0),
            (r'WAITFOR\s+DELAY\s+[\'"]\s*0:0:(\d+)\s*[\'"]', 1.0),
        ]
        for pattern, multiplier in time_patterns:
            match = re.search(pattern, payload, re.IGNORECASE)
            if match:
                try:
                    return int(match.group(1)) * multiplier
                except ValueError:
                    pass  # Logged above or intentional skip
        return None

    @staticmethod
    def get_opposite_condition(payload: str) -> Optional[str]:
        """Generate opposite boolean condition payload."""
        opposites = {
            "'OR'1'='1": "'AND'1'='2",
            "' OR '1'='1": "' AND '1'='2",
            "' OR 1=1": "' AND 1=2",
            '" OR 1=1': '" AND 1=2',
        }
        for true_cond, false_cond in opposites.items():
            if true_cond in payload:
                return payload.replace(true_cond, false_cond)
        
        if " OR " in payload.upper():
            return payload.upper().replace(" OR ", " AND ").replace("=1", "=2").replace("='1'", "='2'")
            
        return None
