"""
Config utilities - Load configuration from JSON/YAML files.
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# Standard config search paths
CONFIG_SEARCH_PATHS = [
    Path("config.json"),
    Path("data/config/scanner_settings.json"),
    Path(Path.home() / ".v8_scanner" / "config.json"),
]


def load_config(path: str = "config.json") -> Optional[Dict[str, Any]]:
    """
    Load configuration from a JSON file.
    
    Args:
        path: Path to config file (relative or absolute)
        
    Returns:
        Parsed config dict, or None if file not found
    """
    config_path = Path(path)
    
    # Try the given path first
    if config_path.exists():
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            logger.error(f"Failed to load config from {config_path}: {e}")
            return None
    
    # Search standard locations
    for search_path in CONFIG_SEARCH_PATHS:
        if search_path.exists():
            try:
                with open(search_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    logger.debug(f"Loaded config from {search_path}")
                    return data
            except (json.JSONDecodeError, IOError) as e:
                logger.warning(f"Failed to load config from {search_path}: {e}")
    
    logger.debug(f"Config file not found: {path}")
    return None
