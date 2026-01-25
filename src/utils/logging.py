"""
V-8 Scanner -  Logging

نظام Logging واحد موحد لكل المشروع.
لا مزيد من ملفين مختلفين للـ logging.

Author: V-8 Security Research Team
"""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

# Colors for terminal output
class Colors:
    """ANSI color codes for terminal."""
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"


class ColoredFormatter(logging.Formatter):
    """
    Colored log formatter for terminal output.
    
    Makes logs easier to read in development.
    """
    
    LEVEL_COLORS = {
        logging.DEBUG: Colors.DIM + Colors.CYAN,
        logging.INFO: Colors.GREEN,
        logging.WARNING: Colors.YELLOW,
        logging.ERROR: Colors.RED,
        logging.CRITICAL: Colors.BOLD + Colors.RED,
    }
    
    def __init__(self, colored: bool = True):
        super().__init__()
        self.colored = colored
    
    def format(self, record: logging.LogRecord) -> str:
        # Time
        timestamp = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        
        # Level
        level = record.levelname[:4]
        
        # Module (shortened)
        module = record.name
        if len(module) > 20:
            module = "..." + module[-17:]
        
        # Message
        message = record.getMessage()
        
        if self.colored and sys.stdout.isatty():
            color = self.LEVEL_COLORS.get(record.levelno, Colors.WHITE)
            return (
                f"{Colors.DIM}{timestamp}{Colors.RESET} "
                f"{color}{level}{Colors.RESET} "
                f"{Colors.CYAN}[{module}]{Colors.RESET} "
                f"{message}"
            )
        else:
            return f"{timestamp} {level} [{module}] {message}"


class FileFormatter(logging.Formatter):
    """
    Detailed formatter for log files.
    
    Includes more information than terminal output.
    """
    
    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        
        level = record.levelname
        module = record.name
        message = record.getMessage()
        
        # Include exception if present
        if record.exc_info:
            import traceback
            message += "\n" + "".join(traceback.format_exception(*record.exc_info))
        
        return f"{timestamp} | {level:8} | {module:30} | {message}"


def setup_logging(
    level: str = "INFO",
    log_file: Optional[str] = None,
    verbose: bool = False,
    debug: bool = False,
    quiet: bool = False,
    colored: bool = True,
) -> logging.Logger:
    """
    Initialize logging for V-8 Scanner.
    
    يُستدعى مرة واحدة فقط في بداية البرنامج.
    
    Args:
        level: Log level (DEBUG, INFO, WARNING, ERROR)
        log_file: Path to log file (optional)
        verbose: Enable verbose output
        debug: Enable debug output
        quiet: Suppress all output except errors
        colored: Use colored terminal output
        
    Returns:
        Root logger
    """
    # Determine effective level
    if debug:
        effective_level = logging.DEBUG
    elif verbose:
        effective_level = logging.DEBUG
    elif quiet:
        effective_level = logging.ERROR
    else:
        effective_level = getattr(logging, level.upper(), logging.INFO)
    
    # Get root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)  # Capture all, filter in handlers
    
    # Clear existing handlers
    root_logger.handlers.clear()
    
    # Console handler
    if not quiet:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(effective_level)
        console_handler.setFormatter(ColoredFormatter(colored=colored))
        root_logger.addHandler(console_handler)
    
    # File handler
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)  # Log everything to file
        file_handler.setFormatter(FileFormatter())
        root_logger.addHandler(file_handler)
    
    # Suppress noisy libraries
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("asyncio").setLevel(logging.WARNING)
    
    # Get scanner logger
    scanner_logger = logging.getLogger("v8scanner")
    scanner_logger.info(f"Logging initialized (level={level}, file={log_file or 'None'})")
    
    return scanner_logger


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger for a specific module.
    
    Args:
        name: Logger name (usually __name__)
        
    Returns:
        Logger instance
    """
    return logging.getLogger(name)


# Convenience function for quick setup
def quick_setup(verbose: bool = False) -> logging.Logger:
    """Quick logging setup for testing/development."""
    return setup_logging(
        level="DEBUG" if verbose else "INFO",
        colored=True,
    )


__all__ = [
    "setup_logging",
    "get_logger",
    "quick_setup",
    "Colors",
    "ColoredFormatter",
    "FileFormatter",
]
