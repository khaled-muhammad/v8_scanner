"""
Unit tests for False Positive Filter Service

Tests filtering logic and confidence calculations.
"""

import pytest
from src.domain.entities.vulnerability import Vulnerability
from src.domain.value_objects.severity import CRITICAL, HIGH, MEDIUM
from src.domain.services.false_positive_filter import FalsePositiveFilter


class TestFalsePositiveFilter:
    """Test suite for false positive filter"""
    
    def test_filter_keeps_real_vulnerabilities(self):
        """Test that real vulnerabilities pass through"""
        filter_service = FalsePositiveFilter()
        
        vuln = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=CRITICAL,
            evidence="Database error: You have an error in your SQL syntax"
        )
        
        result = filter_service.filter([vuln])
        
        assert len(result) == 1
    
    def test_filter_removes_404_errors(self):
        """Test that 404 errors are filtered out"""
        filter_service = FalsePositiveFilter()
        
        vuln = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=HIGH,
            evidence="404 Not Found - Page does not exist"
        )
        
        result = filter_service.filter([vuln])
        
        # Should be filtered out
        assert len(result) == 0
    
    def test_filter_removes_already_marked_false_positives(self):
        """Test that manually marked false positives are removed"""
        filter_service = FalsePositiveFilter()
        
        vuln = Vulnerability.create(
            type="xss",
            url="http://example.com",
            severity=HIGH
        )
        vuln.mark_as_false_positive()
        
        result = filter_service.filter([vuln])
        
        assert len(result) == 0
    
    def test_confidence_calculation(self):
        """Test confidence score calculation"""
        filter_service = FalsePositiveFilter()
        
        # High confidence (real vulnerability)
        vuln1 = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=CRITICAL,
            evidence="SQL error: syntax near SELECT",
            payload="' OR 1=1--"
        )
        vuln1.mark_as_verified()
        
        confidence1 = filter_service.calculate_confidence(vuln1)
        assert confidence1 > 0.7
        
        # Low confidence (likely false positive)
        vuln2 = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=MEDIUM,
            evidence="404 Page Not Found"
        )
        
        confidence2 = filter_service.calculate_confidence(vuln2)
        assert confidence2 < 0.5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
