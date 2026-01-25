"""
Unit tests for Risk Calculator Service

Tests risk scoring and metrics calculation.
"""

import pytest
from src.domain.entities.vulnerability import Vulnerability
from src.domain.value_objects.severity import CRITICAL, HIGH, MEDIUM, LOW
from src.domain.services.risk_calculator import RiskCalculatorService


class TestRiskCalculatorService:
    """Test suite for risk calculator"""
    
    def test_calculate_overall_risk_empty(self):
        """Test risk calculation with no vulnerabilities"""
        calculator = RiskCalculatorService()
        risk = calculator.calculate_overall_risk([])
        assert risk == 0.0
    
    def test_calculate_overall_risk_single_critical(self):
        """Test risk with single critical vulnerability"""
        calculator = RiskCalculatorService()
        
        vuln = Vulnerability.create(
            type="sqli",
            url="http://example.com",
            severity=CRITICAL
        )
        
        risk = calculator.calculate_overall_risk([vuln])
        
        # Should be high (close to 10.0)
        assert risk >= 8.0
    
    def test_calculate_metrics(self):
        """Test comprehensive metrics calculation"""
        calculator = RiskCalculatorService()
        
        vulns = [
            Vulnerability.create(type="sqli", url="http://a.com", severity=CRITICAL),
            Vulnerability.create(type="xss", url="http://b.com", severity=CRITICAL),
            Vulnerability.create(type="rce", url="http://c.com", severity=HIGH),
            Vulnerability.create(type="lfi", url="http://d.com", severity=MEDIUM),
            Vulnerability.create(type="csrf", url="http://e.com", severity=LOW),
        ]
        
        metrics = calculator.calculate_metrics(vulns)
        
        assert metrics.total_count == 5
        assert metrics.critical_count == 2
        assert metrics.high_count == 1
        assert metrics.medium_count == 1
        assert metrics.low_count == 1
        assert metrics.overall_risk_score > 0
    
    def test_classify_risk_level(self):
        """Test risk level classification"""
        calculator = RiskCalculatorService()
        
        assert calculator.classify_risk_level(9.0) == "CRITICAL"
        assert calculator.classify_risk_level(7.0) == "HIGH"
        assert calculator.classify_risk_level(5.0) == "MEDIUM"
        assert calculator.classify_risk_level(3.0) == "LOW"
        assert calculator.classify_risk_level(1.0) == "MINIMAL"
    
    def test_risk_distribution(self):
        """Test risk distribution calculation"""
        calculator = RiskCalculatorService()
        
        vulns = [
            Vulnerability.create(type="sqli", url="http://a.com", severity=CRITICAL),
            Vulnerability.create(type="xss", url="http://b.com", severity=CRITICAL),
            Vulnerability.create(type="rce", url="http://c.com", severity=HIGH),
        ]
        
        distribution = calculator.get_risk_distribution(vulns)
        
        assert distribution["CRITICAL"] == 2
        assert distribution["HIGH"] == 1
        assert distribution["MEDIUM"] == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
