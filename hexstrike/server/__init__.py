# HexStrike AI - Server Package
"""Flask-based API server for HexStrike AI."""

from hexstrike.server.config import app, API_PORT, API_HOST, DEBUG_MODE, setup_logging
from hexstrike.server.routes import register_all_blueprints

# Setup logging
setup_logging()

# Register all blueprints
register_all_blueprints(app)

# Export the configured app
__all__ = ['app', 'API_PORT', 'API_HOST', 'DEBUG_MODE']
