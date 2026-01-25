"""
Configuration Factory Methods - Extracted from config.
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, TYPE_CHECKING

if TYPE_CHECKING:
    from src.core.config import ScannerConfig

logger = logging.getLogger(__name__)


def config_from_cli(cls, args) -> "ScannerConfig":
    """Create config from CLI arguments."""
    config = cls()
    
    if hasattr(args, 'target'):
        config.target_url = args.target
    if hasattr(args, 'concurrency'):
        config.concurrency = args.concurrency
    if hasattr(args, 'timeout'):
        config.timeout = args.timeout
    if hasattr(args, 'verbose'):
        config.verbose = args.verbose
    if hasattr(args, 'debug'):
        config.debug = args.debug
    if hasattr(args, 'output'):
        config.output_path = args.output
    if hasattr(args, 'proxy'):
        config.proxy = args.proxy
    
    # Module toggles
    if hasattr(args, 'no_sqli') and args.no_sqli:
        config.enable_sqli = False
    if hasattr(args, 'no_xss') and args.no_xss:
        config.enable_xss = False
    if hasattr(args, 'no_rce') and args.no_rce:
        config.enable_rce = False
    
    # Evasion
    if hasattr(args, 'no_evasion') and args.no_evasion:
        config.enable_evasion = False
    if hasattr(args, 'ghost_mode'):
        config.enable_evasion = args.ghost_mode
    
    # Auth
    if hasattr(args, 'auth_header'):
        config.auth_header = args.auth_header
    if hasattr(args, 'login_url'):
        config.login_url = args.login_url
    if hasattr(args, 'login_data') and args.login_data:
        try:
            config.login_data = json.loads(args.login_data)
        except json.JSONDecodeError:
            logger.warning("Invalid JSON in --login-data")
    
    return config


def config_from_file(cls, path: str) -> "ScannerConfig":
    """Load config from JSON or YAML file."""
    path = Path(path)
    
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    
    with open(path, 'r') as f:
        if path.suffix in ('.yaml', '.yml'):
            try:
                import yaml
                data = yaml.safe_load(f)
            except ImportError:
                raise ImportError("PyYAML required for YAML config files")
        else:
            data = json.load(f)
    
    return config_from_dict(cls, data)


def config_from_dict(cls, data: Dict[str, Any]) -> "ScannerConfig":
    """Create config from dictionary."""
    config = cls()
    
    for key, value in data.items():
        if hasattr(config, key):
            setattr(config, key, value)
        else:
            logger.warning(f"Unknown config key: {key}")
    
    return config


def config_from_env(cls) -> "ScannerConfig":
    """Create config from environment variables (V8_SCANNER_ prefix)."""
    config = cls()
    prefix = "V8_SCANNER_"
    
    for key, value in os.environ.items():
        if key.startswith(prefix):
            config_key = key[len(prefix):].lower()
            if hasattr(config, config_key):
                current = getattr(config, config_key)
                if isinstance(current, bool):
                    setattr(config, config_key, value.lower() in ('true', '1', 'yes'))
                elif isinstance(current, int):
                    setattr(config, config_key, int(value))
                elif isinstance(current, float):
                    setattr(config, config_key, float(value))
                else:
                    setattr(config, config_key, value)
    
    return config


__all__ = ["config_from_cli", "config_from_file", "config_from_dict", "config_from_env"]
