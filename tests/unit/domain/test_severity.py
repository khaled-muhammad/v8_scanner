"""
Unit tests for Severity value object

Tests all business logic and edge cases.
"""

import pytest
from src.domain.value_objects.severity import (
    Severity,
    SeverityLevel,
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO
)


class TestSeverity:
    """Test suite for Severity value object"""
    
    def test_severity_creation(self):
        """Test creating severity instances"""
        sev = Severity(SeverityLevel.CRITICAL)
        assert sev.level == SeverityLevel.CRITICAL
    
    def test_severity_immutability(self):
        """Test that severity is immutable (frozen dataclass)"""
        sev = Severity(SeverityLevel.HIGH)
        with pytest.raises(AttributeError):
            sev.level = SeverityLevel.LOW  # Should fail - immutable
    
    def test_severity_score_mapping(self):
        """Test CVSS score mapping"""
        assert CRITICAL.score == 10.0
        assert HIGH.score == 7.5
        assert MEDIUM.score == 5.0
        assert LOW.score == 2.5
        assert INFO.score == 0.0
    
    def test_is_critical(self):
        """Test critical detection"""
        assert CRITICAL.is_critical() is True
        assert HIGH.is_critical() is False
        assert MEDIUM.is_critical() is False
    
    def test_is_high_or_critical(self):
        """Test high/critical detection"""
        assert CRITICAL.is_high_or_critical() is True
        assert HIGH.is_high_or_critical() is True
        assert MEDIUM.is_high_or_critical() is False
        assert LOW.is_high_or_critical() is False
    
    def test_severity_string_representation(self):
        """Test string conversion"""
        assert str(CRITICAL) == "CRITICAL"
        assert str(HIGH) == "HIGH"
        assert str(MEDIUM) == "MEDIUM"
    
    def test_severity_comparison(self):
        """Test severity comparisons"""
        assert CRITICAL > HIGH
        assert HIGH > MEDIUM
        assert MEDIUM > LOW
        assert LOW > INFO
        assert CRITICAL > INFO
    
    def test_severity_equality(self):
        """Test severity equality"""
        sev1 = Severity(SeverityLevel.CRITICAL)
        sev2 = Severity(SeverityLevel.CRITICAL)
        sev3 = Severity(SeverityLevel.HIGH)
        
        assert sev1 == sev2
        assert sev1 != sev3
    
    def test_constants_available(self):
        """Test that convenient constants are available"""
        assert CRITICAL.level == SeverityLevel.CRITICAL
        assert HIGH.level == SeverityLevel.HIGH
        assert MEDIUM.level == SeverityLevel.MEDIUM
        assert LOW.level == SeverityLevel.LOW
        assert INFO.level == SeverityLevel.INFO


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
