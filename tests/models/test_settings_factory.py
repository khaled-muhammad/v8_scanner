"""
Unit tests for SettingsFactory.

Tests all factory methods and profile configurations.

Author: V-8 Scanner Team
Version: 1.0.0
"""

import pytest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.models.settings_factory import SettingsFactory
from src.models.v8_config import Settings


class TestFactoryMethods:
    """Test factory creation methods."""
    
    def test_create_default(self):
        """Test creating default settings."""
        settings = SettingsFactory.create_default()
        
        assert settings is not None
        assert isinstance(settings, Settings)
    
    def test_create_from_dict(self):
        """Test creating settings from dictionary."""
        config = {
            'target': 'http://dict.com',
            'max_depth': 15,
            'concurrency': 20
        }
        
        settings = SettingsFactory.create_from_dict(config)
        
        assert settings.target == 'http://dict.com'
        assert settings.max_depth == 15
        assert settings.concurrency == 20
    
    def test_create_for_testing(self):
        """Test creating test settings with defaults."""
        settings = SettingsFactory.create_for_testing()
        
        # Test defaults
        assert settings.db_path == ':memory:'
        assert settings.concurrency == 1
        assert settings.deterministic_mode is True
        assert settings.safe_mode is True
    
    def test_create_for_testing_with_overrides(self):
        """Test creating test settings with overrides."""
        settings = SettingsFactory.create_for_testing(
            target='http://custom-test.com',
            max_depth=3
        )
        
        # Override applied
        assert settings.target == 'http://custom-test.com'
        assert settings.max_depth == 3
        
        # Defaults still present
        assert settings.db_path == ':memory:'
    
    def test_create_for_development(self):
        """Test creating development settings."""
        settings = SettingsFactory.create_for_development(
            target='http://localhost:8080'
        )
        
        assert settings.target == 'http://localhost:8080'
        assert settings.allow_localhost is True
        assert settings.allow_private_ips is True
    
    def test_clone_settings(self):
        """Test cloning settings."""
        original = SettingsFactory.create_for_scan(
            target='http://original.com',
            profile='balanced'
        )
        
        clone = SettingsFactory.clone(original, max_depth=99)
        
        # Clone has override
        assert clone.max_depth == 99
        
        # Clone inherited other settings
        assert clone.target == 'http://original.com'
        assert clone.concurrency == 10  # From balanced profile
        
        # Different instances
        assert clone is not original
        
        # Original unchanged
        assert original.max_depth == 5  # Original balanced profile default


class TestProfiles:
    """Test scan profile configurations."""
    
    def test_quick_profile(self):
        """Test quick scan profile."""
        settings = SettingsFactory.create_for_scan(
            target='http://quick.com',
            profile='quick'
        )
        
        assert settings.target == 'http://quick.com'
        assert settings.max_depth == 2
        assert settings.concurrency == 15
        assert settings.max_concurrent_scans == 30
    
    def test_balanced_profile(self):
        """Test balanced scan profile."""
        settings = SettingsFactory.create_for_scan(
            target='http://balanced.com',
            profile='balanced'
        )
        
        assert settings.target == 'http://balanced.com'
        assert settings.max_depth == 5
        assert settings.concurrency == 10
        assert settings.max_concurrent_scans == 20
    
    def test_intensive_profile(self):
        """Test intensive scan profile."""
        settings = SettingsFactory.create_for_scan(
            target='http://intensive.com',
            profile='intensive'
        )
        
        assert settings.target == 'http://intensive.com'
        assert settings.max_depth == 10
        assert settings.concurrency == 5
        assert settings.max_concurrent_scans == 10
    
    def test_stealth_profile(self):
        """Test stealth scan profile."""
        settings = SettingsFactory.create_for_scan(
            target='http://stealth.com',
            profile='stealth'
        )
        
        assert settings.target == 'http://stealth.com'
        assert settings.max_depth == 8
        assert settings.concurrency == 3
        assert settings.stealth_mode is True
        assert settings.min_delay == 1.0
        assert settings.max_delay == 3.0
    
    def test_invalid_profile_raises(self):
        """Test invalid profile raises ValueError."""
        with pytest.raises(ValueError, match="Unknown profile"):
            SettingsFactory.create_for_scan(
                target='http://test.com',
                profile='invalid_profile'
            )
    
    def test_profile_with_overrides(self):
        """Test profile with additional overrides."""
        settings = SettingsFactory.create_for_scan(
            target='http://override.com',
            profile='balanced',
            max_depth=99,  # Override profile default
            custom_setting='value'
        )
        
        # Override applied
        assert settings.max_depth == 99
        
        # Profile defaults still present
        assert settings.concurrency == 10
        
        # Target set
        assert settings.target == 'http://override.com'


class TestProfileUtilities:
    """Test profile utility methods."""
    
    def test_get_profile_names(self):
        """Test getting list of profile names."""
        names = SettingsFactory.get_profile_names()
        
        assert 'quick' in names
        assert 'balanced' in names
        assert 'intensive' in names
        assert 'stealth' in names
        assert len(names) == 4
    
    def test_get_profile_config(self):
        """Test getting profile configuration."""
        config = SettingsFactory.get_profile_config('intensive')
        
        assert config['max_depth'] == 10
        assert config['concurrency'] == 5
        assert isinstance(config, dict)
    
    def test_get_invalid_profile_config(self):
        """Test getting invalid profile raises."""
        with pytest.raises(ValueError, match="Unknown profile"):
            SettingsFactory.get_profile_config('nonexistent')


class TestEdgeCases:
    """Test edge cases and special scenarios."""
    
    def test_all_profiles_valid(self):
        """Test all defined profiles can be created."""
        for profile_name in SettingsFactory.get_profile_names():
            settings = SettingsFactory.create_for_scan(
                target=f'http://{profile_name}.com',
                profile=profile_name
            )
            assert settings is not None
            assert settings.target == f'http://{profile_name}.com'
    
    def test_settings_isolation(self):
        """Test created settings are isolated instances."""
        settings1 = SettingsFactory.create_for_testing(target='http://site1.com')
        settings2 = SettingsFactory.create_for_testing(target='http://site2.com')
        
        # Different instances
        assert settings1 is not settings2
        
        # Different values
        assert settings1.target != settings2.target
    
    def test_empty_overrides(self):
        """Test creating with empty overrides works."""
        settings = SettingsFactory.create_for_testing()
        
        assert settings is not None
        assert settings.db_path == ':memory:'


def test_factory_workflow():
    """Integration test for factory usage."""
    # Create for scan
    scan_settings = SettingsFactory.create_for_scan(
        target='http://production.com',
        profile='intensive'
    )
    
    # Create for testing
    test_settings = SettingsFactory.create_for_testing(
        target='http://test.com'
    )
    
    # Clone and modify
    modified = SettingsFactory.clone(
        scan_settings,
        max_depth=20
    )
    
    # All different instances
    assert scan_settings is not test_settings
    assert scan_settings is not modified
    assert modified is not test_settings
    
    # Each has correct config
    assert scan_settings.max_depth == 10  # intensive default
    assert test_settings.db_path == ':memory:'  # test default
    assert modified.max_depth == 20  # override


if __name__ == '__main__':
    pytest.main([__file__, '-v', '--tb=short'])
