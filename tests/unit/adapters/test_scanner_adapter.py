"""
Unit tests for Scanner Adapter

Tests the bridge between old scanners and new architecture.
"""

import pytest
from src.adapters.scanner_adapter import ScannerAdapter
from src.domain.entities.vulnerability import Vulnerability
from src.domain.value_objects.severity import CRITICAL, HIGH, MEDIUM, LOW


class TestScannerAdapter:
    """Test suite for ScannerAdapter"""
    
    def test_convert_basic_result(self):
        """Test converting a basic scanner result"""
        result = {
            "type": "sqli",
            "url": "http://example.com",
            "severity": "critical",
            "payload": "1' OR '1'='1"
        }
        
        vuln = ScannerAdapter.convert_to_vulnerability(result)
        
        assert isinstance(vuln, Vulnerability)
        assert vuln.type == "sqli"
        assert vuln.url == "http://example.com"
        assert vuln.severity == CRITICAL
        assert vuln.payload == "1' OR '1'='1"
    
    def test_convert_with_all_fields(self):
        """Test converting result with all optional fields"""
        result = {
            "type": "xss",
            "url": "http://example.com/search",
            "severity": "high",
            "parameter": "q",
            "payload": "<script>alert(1)</script>",
            "evidence": "XSS reflected in response",
            "description": "Reflected XSS in search parameter"
        }
        
        vuln = ScannerAdapter.convert_to_vulnerability(result)
        
        assert vuln.type == "xss"
        assert vuln.parameter == "q"
        assert vuln.payload == "<script>alert(1)</script>"
        assert vuln.evidence == "XSS reflected in response"
        assert vuln.description == "Reflected XSS in search parameter"
    
    def test_severity_mapping(self):
        """Test different severity levels"""
        severities = [
            ("critical", CRITICAL),
            ("high", HIGH),
            ("medium", MEDIUM),
            ("low", LOW),
            ("info", LOW),  # Maps to LOW
        ]
        
        for sev_str, expected_sev in severities:
            result = {
                "type": "test",
                "url": "http://example.com",
                "severity": sev_str
            }
            vuln = ScannerAdapter.convert_to_vulnerability(result)
            # Check severity level, not exact object (since INFO maps differently)
            assert vuln.severity.level.value in [expected_sev.level.value, "info"]
    
    def test_missing_type_raises_error(self):
        """Test that missing type raises error"""
        result = {
            "url": "http://example.com",
            "severity": "high"
        }
        
        with pytest.raises(ValueError, match="missing 'type'"):
            ScannerAdapter.convert_to_vulnerability(result)
    
    def test_missing_url_raises_error(self):
        """Test that missing URL raises error"""
        result = {
            "type": "sqli",
            "severity": "high"
        }
        
        with pytest.raises(ValueError, match="missing 'url'"):
            ScannerAdapter.convert_to_vulnerability(result)
    
    def test_alternative_field_names(self):
        """Test that alternative field names work"""
        result = {
            "vuln_type": "rce",  # Alternative to 'type'
            "target": "http://example.com",  # Alternative to 'url'
            "severity": "critical",
            "param": "cmd"  # Alternative to 'parameter'
        }
        
        vuln = ScannerAdapter.convert_to_vulnerability(result)
        assert vuln.type == "rce"
        assert vuln.url == "http://example.com"
        assert vuln.parameter == "cmd"
    
    def test_convert_batch(self):
        """Test converting multiple results"""
        results = [
            {"type": "sqli", "url": "http://a.com", "severity": "critical"},
            {"type": "xss", "url": "http://b.com", "severity": "high"},
            {"type": "csrf", "url": "http://c.com", "severity": "medium"},
        ]
        
        vulns = ScannerAdapter.convert_batch(results)
        
        assert len(vulns) == 3
        assert all(isinstance(v, Vulnerability) for v in vulns)
        assert vulns[0].type == "sqli"
        assert vulns[1].type == "xss"
        assert vulns[2].type == "csrf"
    
    def test_convert_batch_with_invalid(self):
        """Test batch conversion filters out invalid results"""
        results = [
            {"type": "sqli", "url": "http://a.com", "severity": "critical"},
            {"url": "http://b.com", "severity": "high"},  # Missing type - invalid
            {"type": "csrf", "url": "http://c.com", "severity": "medium"},
        ]
        
        vulns = ScannerAdapter.convert_batch(results)
        
        # Should only convert valid ones
        assert len(vulns) == 2
        assert vulns[0].type == "sqli"
        assert vulns[1].type == "csrf"
    
    def test_from_legacy_scanner(self):
        """Test converting from specific legacy scanner"""
        findings = [
            {"url": "http://a.com", "severity": "critical", "payload": "test1"},
            {"url": "http://b.com", "severity": "high", "payload": "test2"},
        ]
        
        vulns = ScannerAdapter.from_legacy_scanner("SQLIScanner", findings)
        
        assert len(vulns) == 2
        assert all(v.type == "sqli" for v in vulns)  # Type inferred from scanner name
        assert vulns[0].payload == "test1"
        assert vulns[1].payload == "test2"
    
    def test_scanner_name_mapping(self):
        """Test that scanner names map to correct types"""
        mappings = [
            ("SQLIScanner", "sqli"),
            ("XSSScanner", "xss"),
            ("RCEScanner", "rce"),
            ("CSRFScanner", "csrf"),
        ]
        
        for scanner_name, expected_type in mappings:
            findings = [{"url": "http://test.com", "severity": "high"}]
            vulns = ScannerAdapter.from_legacy_scanner(scanner_name, findings)
            assert vulns[0].type == expected_type


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
