"""
Unit tests for ConfigManager.

Tests configuration loading, validation, fallback, and environment overrides.
"""

import pytest
import json
import os
from pathlib import Path

from src.config import ConfigManager, get_config
from src.exceptions import ConfigurationError


class TestConfigManagerInit:
    """Test ConfigManager initialization."""
    
    def test_init_with_valid_config(self, config_file):
        """Test initialization with a valid config file."""
        config = ConfigManager(config_path=config_file)
        assert config.config_path == config_file
        assert config.get('target') == 'https://test.example.com'
        assert config.get('max_depth') == 5
    
    def test_init_with_empty_config(self, empty_config_file):
        """Test initialization with empty config file raises error."""
        with pytest.raises(ConfigurationError) as exc_info:
            ConfigManager(config_path=empty_config_file)
        assert "empty" in str(exc_info.value).lower()
    
    def test_init_with_invalid_json(self, invalid_config_file):
        """Test initialization with invalid JSON raises error."""
        with pytest.raises(ConfigurationError) as exc_info:
            ConfigManager(config_path=invalid_config_file)
        assert "json" in str(exc_info.value).lower()
    
    def test_init_without_path_uses_defaults(self, monkeypatch, temp_dir):
        """Test initialization without path uses default config."""
        # Change to temp directory so no config files are found
        monkeypatch.chdir(temp_dir)
        config = ConfigManager()
        assert config.get('target') == 'https://example.com'
        assert config.config_path is None


class TestConfigManagerValidation:
    """Test configuration validation."""
    
    def test_validation_passes_with_required_keys(self, config_file):
        """Test validation passes when all required keys are present."""
        config = ConfigManager(config_path=config_file)
        # Should not raise
        assert config.get('target') is not None
    
    def test_validation_fails_without_required_keys(self, temp_dir):
        """Test validation fails when required keys are missing."""
        incomplete_config = temp_dir / "incomplete.json"
        with open(incomplete_config, 'w') as f:
            json.dump({"max_depth": 5}, f)  # Missing required keys
        
        with pytest.raises(ConfigurationError) as exc_info:
            ConfigManager(config_path=incomplete_config)
        assert "required" in str(exc_info.value).lower()


class TestConfigManagerGetSet:
    """Test get and set operations."""
    
    def test_get_existing_key(self, config_file):
        """Test getting an existing key."""
        config = ConfigManager(config_path=config_file)
        assert config.get('target') == 'https://test.example.com'
    
    def test_get_nonexistent_key_returns_default(self, config_file):
        """Test getting a non-existent key returns default."""
        config = ConfigManager(config_path=config_file)
        assert config.get('nonexistent', default='default_value') == 'default_value'
    
    def test_get_nonexistent_key_returns_none(self, config_file):
        """Test getting a non-existent key without default returns None."""
        config = ConfigManager(config_path=config_file)
        assert config.get('nonexistent') is None
    
    def test_set_key(self, config_file):
        """Test setting a configuration value."""
        config = ConfigManager(config_path=config_file)
        config.set('new_key', 'new_value')
        assert config.get('new_key') == 'new_value'
    
    def test_set_overrides_existing(self, config_file):
        """Test setting overwrites existing value."""
        config = ConfigManager(config_path=config_file)
        config.set('target', 'https://new.example.com')
        assert config.get('target') == 'https://new.example.com'


class TestConfigManagerDictAccess:
    """Test dict-like access."""
    
    def test_getitem(self, config_file):
        """Test dict-like getitem access."""
        config = ConfigManager(config_path=config_file)
        assert config['target'] == 'https://test.example.com'
    
    def test_setitem(self, config_file):
        """Test dict-like setitem access."""
        config = ConfigManager(config_path=config_file)
        config['new_key'] = 'new_value'
        assert config['new_key'] == 'new_value'
    
    def test_contains(self, config_file):
        """Test 'in' operator."""
        config = ConfigManager(config_path=config_file)
        assert 'target' in config
        assert 'nonexistent' not in config


class TestConfigManagerEnvOverrides:
    """Test environment variable overrides."""
    
    def test_env_override_string(self, config_file, monkeypatch):
        """Test environment variable override for string value."""
        monkeypatch.setenv('V8_TARGET', 'https://env.example.com')
        config = ConfigManager(config_path=config_file)
        assert config.get('target') == 'https://env.example.com'
    
    def test_env_override_json(self, config_file, monkeypatch):
        """Test environment variable override for JSON value."""
        monkeypatch.setenv('V8_MAX_DEPTH', '10')
        config = ConfigManager(config_path=config_file)
        assert config.get('max_depth') == 10


class TestConfigManagerSaveReload:
    """Test save and reload operations."""
    
    def test_save(self, config_file, temp_dir):
        """Test saving configuration to file."""
        config = ConfigManager(config_path=config_file)
        config.set('new_key', 'new_value')
        
        save_path = temp_dir / "saved_config.json"
        config.save(path=save_path)
        
        # Verify file was created and contains data
        assert save_path.exists()
        with open(save_path) as f:
            saved_data = json.load(f)
        assert saved_data['new_key'] == 'new_value'
    
    def test_reload(self, config_file, temp_dir):
        """Test reloading configuration from disk."""
        config = ConfigManager(config_path=config_file)
        original_target = config.get('target')
        
        # Modify the file
        with open(config_file, 'r') as f:
            data = json.load(f)
        data['target'] = 'https://modified.example.com'
        with open(config_file, 'w') as f:
            json.dump(data, f)
        
        # Reload
        config.reload()
        assert config.get('target') == 'https://modified.example.com'


class TestGlobalConfig:
    """Test global config singleton."""
    
    def test_get_config_returns_singleton(self):
        """Test get_config returns same instance."""
        config1 = get_config()
        config2 = get_config()
        assert config1 is config2
    
    def test_get_config_reload(self):
        """Test get_config with reload parameter."""
        config1 = get_config()
        config2 = get_config(reload=True)
        # After reload, should still be same instance but reloaded
        assert isinstance(config2, ConfigManager)
