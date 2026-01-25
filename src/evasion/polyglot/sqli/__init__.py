"""
SQLi Polyglot Module - Dynamic Generation

Uses the Recursive Grammar Engine to provide payloads.
"""

from src.scanners.sqli.grammar import get_sqli_grammar_engine, DatabaseType

def get_all_payloads() -> list:
    """Get dynamically generated SQLi payloads."""
    engine = get_sqli_grammar_engine()
    # Generate a robust mix of checks
    payloads = engine.generate(count=50, complexity=3)
    return payloads

def get_by_database(db_type: str) -> list:
    """Get payloads for specific database."""
    engine = get_sqli_grammar_engine()
    # Map string to enum
    db_map = {
        "mysql": DatabaseType.MYSQL,
        "postgresql": DatabaseType.POSTGRES,
        "mssql": DatabaseType.MSSQL,
        "oracle": DatabaseType.ORACLE,
    }
    target_db = db_map.get(db_type.lower(), DatabaseType.GENERIC)
    return engine.generate(count=20, db_type=target_db, complexity=3)

# Compatibility exports
PAYLOADS = [] 
