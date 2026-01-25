"""
Unit tests for Vulnerability Deduplication Service

Tests all deduplication strategies and edge cases.
"""

import pytest
from src.domain.entities.vulnerability import Vulnerability
from src.domain.value_objects.severity import CRITICAL, HIGH, MEDIUM, LOW
from src.domain.services.vulnerability_deduplication import VulnerabilityDeduplicationService


class TestVulnerabilityDeduplicationService:
    """Test suite for deduplication service"""
    
    def test_deduplicate_exact_duplicates(self):
        """Test removing exact duplicates"""
        service = VulnerabilityDeduplicationService()
        
        # Create exact duplicates
        vuln1 = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=CRITICAL,
            parameter="id"
        )
        vuln2 = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=HIGH,  # Different severity
            parameter="id"
        )
        
        result = service.deduplicate([vuln1, vuln2])
        
        
        result = service.deduplicate(vulns)
        
        # All unique - should keep all
        assert len(result) == 3
    
    def test_deduplicate_empty_list(self):
        """Test deduplication with empty list"""
        service = VulnerabilityDeduplicationService()
        result = service.deduplicate([])
        assert result == []
    
    def test_choose_verified_over_unverified(self):
        """Test that verified vulnerability is preferred"""
        service = VulnerabilityDeduplicationService()
        
        vuln1 = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=HIGH,
            parameter="id"
        )
        vuln2 = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=HIGH,
            parameter="id"
        )
        vuln2.mark_as_verified()
        
        result = service.deduplicate([vuln1, vuln2])
        
        assert len(result) == 1
        assert result[0].verified is True
    
    def test_similarity_calculation(self):
        """Test similarity scoring"""
        service = VulnerabilityDeduplicationService()
        
        vuln1 = Vulnerability.create(
            type="sqli",
            url="http://example.com/page",
            severity=CRITICAL,
            payload="1' OR '1'='1",
            evidence="SQL syntax error detected"
        )
        vuln2 = Vulnerability.create(
            type="sqli",
            url="http://example.com/page",
            severity=CRITICAL,
            payload="1' OR '1'='1",
            evidence="SQL syntax error found"
        )
        
        similarity = service._calculate_similarity(vuln1, vuln2)
        
        # Should be high similarity (same type, url, similar evidence)
        assert similarity > 0.7


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
