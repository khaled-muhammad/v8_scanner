#!/usr/bin/env python3
"""
HexStrike AI - Server Configuration

Flask app creation, environment variables, constants, and logging setup.
"""

import logging
import os
import sys

from flask import Flask

# ============================================================================
# LOGGING CONFIGURATION (MUST BE FIRST)
# ============================================================================

# Configure logging with fallback for permission issues
try:
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler('hexstrike.log')
        ]
    )
except PermissionError:
    # Fallback to console-only logging if file creation fails
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout)
        ]
    )

logger = logging.getLogger('hexstrike')

# ============================================================================
# FLASK APP
# ============================================================================

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

# ============================================================================
# CONFIGURATION CONSTANTS
# ============================================================================

API_PORT = int(os.environ.get('HEXSTRIKE_PORT', 8888))
API_HOST = os.environ.get('HEXSTRIKE_HOST', '127.0.0.1')
DEBUG_MODE = os.environ.get("DEBUG_MODE", "0").lower() in ("1", "true", "yes", "y")
COMMAND_TIMEOUT = 300  # 5 minutes default timeout
CACHE_SIZE = 1000
CACHE_TTL = 3600  # 1 hour

# Security: Optional API key (set HEXSTRIKE_API_KEY env var to enable)
API_KEY = os.environ.get('HEXSTRIKE_API_KEY', '')

# Rate limiting: requests per minute per IP (0 = disabled)
RATE_LIMIT_RPM = int(os.environ.get('HEXSTRIKE_RATE_LIMIT', 120))

# ============================================================================
# RATE LIMITING + API KEY MIDDLEWARE
# ============================================================================

import time
import threading
from functools import wraps
from flask import request as flask_request, jsonify as flask_jsonify

_rate_limit_store: dict = {}  # {ip: [timestamps]}
_rate_limit_lock = threading.Lock()


def _check_rate_limit(ip: str) -> bool:
    """Return True if request is allowed, False if rate-limited."""
    if RATE_LIMIT_RPM <= 0:
        return True
    now = time.time()
    window = 60.0  # 1-minute window
    with _rate_limit_lock:
        timestamps = _rate_limit_store.get(ip, [])
        # Prune expired entries
        timestamps = [t for t in timestamps if now - t < window]
        if len(timestamps) >= RATE_LIMIT_RPM:
            _rate_limit_store[ip] = timestamps
            return False
        timestamps.append(now)
        _rate_limit_store[ip] = timestamps
    return True


@app.before_request
def _security_middleware():
    """Apply API key auth and rate limiting to all /api/ routes."""
    if not flask_request.path.startswith('/api/'):
        return None  # Skip non-API routes (health, static, etc.)

    # API Key check (only if configured)
    if API_KEY:
        provided = (
            flask_request.headers.get('X-API-Key', '') or
            flask_request.args.get('api_key', '')
        )
        if provided != API_KEY:
            return flask_jsonify({"error": "Unauthorized: invalid or missing API key"}), 401

    # Rate limiting
    client_ip = flask_request.remote_addr or "unknown"
    if not _check_rate_limit(client_ip):
        return flask_jsonify({
            "error": f"Rate limit exceeded ({RATE_LIMIT_RPM} requests/min)",
        }), 429


# ============================================================================
# ENHANCED LOGGING WITH COLORS
# ============================================================================

class ColoredFormatter(logging.Formatter):
    """Custom formatter with colors and emojis"""

    COLORS = {
        'DEBUG': '\033[38;5;240m',
        'INFO': '\033[38;5;46m',
        'WARNING': '\033[38;5;208m',
        'ERROR': '\033[38;5;196m',
        'CRITICAL': '\033[48;5;196m\033[38;5;15m\033[1m'
    }
    EMOJIS = {
        'DEBUG': '🔍',
        'INFO': '✅',
        'WARNING': '⚠️',
        'ERROR': '❌',
        'CRITICAL': '🔥'
    }
    RESET = '\033[0m'

    def format(self, record):
        color = self.COLORS.get(record.levelname, self.RESET)
        emoji = self.EMOJIS.get(record.levelname, '')
        record.msg = f"{color}{emoji} {record.msg}{self.RESET}"
        return super().format(record)


def setup_logging():
    """Setup enhanced logging with colors and formatting"""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(ColoredFormatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    ))

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)

    # Suppress noisy third-party loggers
    logging.getLogger('werkzeug').setLevel(logging.WARNING)
    logging.getLogger('urllib3').setLevel(logging.WARNING)
