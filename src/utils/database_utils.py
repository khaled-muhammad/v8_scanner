"""
Database utilities for V8 Scanner.
Contains functions for working with the SQLite database.
"""

import logging
import os
import sqlite3
from pathlib import Path
from typing import Optional, Union

logger = logging.getLogger(__name__)

DEFAULT_DB_FILENAME = "results.db"
DEFAULT_DB_DIR = Path(__file__).resolve().parents[2] / "data" / "database"
DEFAULT_DB_PATH = DEFAULT_DB_DIR / DEFAULT_DB_FILENAME


class ScannerConnection(sqlite3.Connection):
    """Custom SQLite connection allowing metadata attributes."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Default metadata flag; updated by init_db
        self._is_memory_fallback: bool = False


def _resolve_db_path(db_path: Optional[Union[str, os.PathLike]]) -> Union[str, Path]:
    """Resolve the desired database path, defaulting to the project data directory."""
    if db_path in (None, ""):
        return DEFAULT_DB_PATH
    if isinstance(db_path, str) and db_path.strip() == ":memory:":
        return ":memory:"
    return Path(db_path)


def _ensure_directory(path: Path) -> bool:
    """Ensure the parent directory for the given path exists.

    Returns True if directory exists or was created successfully, False otherwise.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return True
    except OSError as exc:
        logger.error("Unable to create database directory %s: %s", path.parent, exc)
        return False


def init_db(db_path=None):
    """
    Initialize the SQLite database.

    Args:
        db_path: Optional path to database file

    Returns:
        SQLite connection
    """
    target_path = _resolve_db_path(db_path)
    using_memory = False

    if isinstance(target_path, Path):
        if not _ensure_directory(target_path):
            target_path = ":memory:"
            using_memory = True
        else:
            target_path = str(target_path)

    connect_kwargs = {"factory": ScannerConnection}

    try:
        conn = sqlite3.connect(target_path, **connect_kwargs)
    except sqlite3.Error as exc:
        logger.error("Failed to initialize database at %s: %s", target_path, exc)
        target_path = ":memory:"
        using_memory = True
        conn = sqlite3.connect(target_path, **connect_kwargs)

    c = conn.cursor()
    c.execute(
        """CREATE TABLE IF NOT EXISTS results 
                (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                 section TEXT, 
                 target TEXT, 
                 detail TEXT, 
                 timestamp TEXT)"""
    )
    conn.commit()

    # Ensure legacy databases have the expected schema
    try:
        columns = {row[1] for row in c.execute("PRAGMA table_info(results)")}
        if "target" not in columns:
            logger.warning("Adding missing 'target' column to results table")
            c.execute("ALTER TABLE results ADD COLUMN target TEXT")
            conn.commit()
    except sqlite3.Error as exc:  # pragma: no cover - defensive logging
        logger.error("Failed to verify results table schema: %s", exc)

    # Create performance index for common report queries
    try:
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_results_section_timestamp ON results(section, timestamp)"
        )
        conn.commit()
    except sqlite3.Error as exc:
        logger.error("Failed to create results index: %s", exc)

    if using_memory or target_path == ":memory:":
        logger.warning("Using in-memory database; scan results will not persist.")
        conn._is_memory_fallback = True
    else:
        logger.debug("Database initialized at %s", target_path)
        conn._is_memory_fallback = False

    return conn


class DatabaseConnection:
    """
    Context manager for database connections.
    Ensures proper resource cleanup.
    """

    def __init__(self, db_path=None):
        """
        Initialize database connection.

        Args:
            db_path: Optional path to database file
        """
        self.db_path = db_path
        self.conn = None

    def __enter__(self):
        """
        Enter the context manager.

        Returns:
            SQLite connection
        """
        self.conn = init_db(self.db_path)
        return self.conn

    def __exit__(self, exc_type, exc_val, exc_tb):
        """
        Exit the context manager and clean up resources.

        Args:
            exc_type: Exception type if an exception was raised
            exc_val: Exception value if an exception was raised
            exc_tb: Exception traceback if an exception was raised
        """
        if self.conn:
            try:
                self.conn.close()
                logger.debug("Database connection closed successfully")
            except Exception as e:
                logger.error(f"Error closing database connection: {e}")


def index_exists(conn: sqlite3.Connection, index_name: str) -> bool:
    try:
        cur = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name=?",
            (index_name,),
        )
        return cur.fetchone() is not None
    except sqlite3.Error:
        return False


def explain_query_plan(conn: sqlite3.Connection, sql: str) -> list[tuple]:
    """Return EXPLAIN QUERY PLAN rows for the given SQL statement.
    
    Security: Only accepts safe SELECT statements to prevent SQL injection.
    """
    from src.utils.security_validation import validate_sql_statement
    
    try:
        # Validate SQL to prevent injection
        if not validate_sql_statement(sql):
            logger.error("Invalid SQL statement rejected for security reasons")
            return []
        
        # Safe to execute after validation
        cur = conn.execute("EXPLAIN QUERY PLAN " + sql)
        return cur.fetchall()
    except sqlite3.Error as exc:
        logger.error("Failed to run EXPLAIN QUERY PLAN: %s", exc)
        return []


