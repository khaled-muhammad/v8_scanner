"""
Unit tests for CVE enrichment module.
"""

import json
from pathlib import Path
import sys

# Add project root to path
project_root = Path(__file__).parents[2]
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

import pytest


@pytest.fixture
def sample_cve_db(tmp_path):
    """Create a temporary CVE database for testing."""
    db_data = {
        "sqli": [
            {
                "id": "CVE-2023-1234",
                "cvss": 9.8,
                "description": "critical sql injection vulnerability",
                "published": "2023-01-15",
                "remediation": "Update to version 2.0"
            },
            {
                "id": "CVE-2023-5678",
                "cvss": 7.5,
                "description": "high severity sql injection",
                "published": "2023-02-20",
                "remediation": "Apply security patch"
            }
        ],
        "xss": [
            {
                "id": "CVE-2023-9999",
                "cvss": 6.1,
                "description": "cross-site scripting in user input",
                "published": "2023-03-10",
                "remediation": "Sanitize user input"
            }
        ],
        "rce": []
    }
    
    db_path = tmp_path / "cve_database.json"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(db_path, "w", encoding="utf-8") as f:
        json.dump(db_data, f)
    
    return db_path


def test_cve_enricher_initialization(sample_cve_db):
    """Test CVE enricher initializes correctly."""
    # Import inside test to avoid early import issues
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(sample_cve_db)
    assert enricher.cve_data is not None
    assert "sqli" in enricher.cve_data
    assert len(enricher.cve_data["sqli"]) == 2


def test_section_to_vuln_type_mapping():
    """Test vulnerability section to CVE category mapping."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(Path("nonexistent.json"))
    
    assert enricher._map_section_to_vuln_type("sql injection") == "sqli"
    assert enricher._map_section_to_vuln_type("SQL") == "sqli"
    assert enricher._map_section_to_vuln_type("xss") == "xss"
    assert enricher._map_section_to_vuln_type("cross-site scripting") == "xss"
    assert enricher._map_section_to_vuln_type("unknown") is None


def test_enrich_finding_sql_injection(sample_cve_db):
    """Test enriching SQL injection finding."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(sample_cve_db)
    
    finding = {
        "section": "SQL Injection",
        "url": "http://example.com/api",
        "parameter": "id",
        "severity": "high"
    }
    
    enriched = enricher.enrich_finding(finding)
    
    assert "cve_ids" in enriched
    assert len(enriched["cve_ids"]) > 0
    assert "CVE-2023-1234" in enriched["cve_ids"]
    assert enriched["cvss_score"] == 9.8
    assert enriched["severity"] == "Critical"
    assert "cve_references" in enriched


def test_enrich_finding_no_match(sample_cve_db):
    """Test enriching finding with no CVE match."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(sample_cve_db)
    
    finding = {
        "section": "Unknown Vulnerability",
        "url": "http://example.com/api"
    }
    
    enriched = enricher.enrich_finding(finding)
    
    # Should return original finding unchanged
    assert "cve_ids" not in enriched
    assert enriched == finding


def test_enrich_findings_batch(sample_cve_db):
    """Test enriching multiple findings."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(sample_cve_db)
    
    findings = [
        {"section": "SQL Injection", "url": "http://test1.com"},
        {"section": "XSS", "url": "http://test2.com"},
        {"section": "Unknown", "url": "http://test3.com"}
    ]
    
    enriched_findings = enricher.enrich_findings(findings)
    
    assert len(enriched_findings) == 3
    assert "cve_ids" in enriched_findings[0]  # SQL injection enriched
    assert "cve_ids" in enriched_findings[1]  # XSS enriched
    assert "cve_ids" not in enriched_findings[2]  # Unknown not enriched


def test_severity_calculation():
    """Test CVSS score to severity mapping."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(Path("nonexistent.json"))
    
    assert enricher._calculate_severity(9.5) == "Critical"
    assert enricher._calculate_severity(8.0) == "High"
    assert enricher._calculate_severity(5.5) == "Medium"
    assert enricher._calculate_severity(2.0) == "Low"
    assert enricher._calculate_severity(0.0) == "Info"


def test_max_cvss_extraction():
    """Test extracting maximum CVSS score."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(Path("nonexistent.json"))
    
    cves = [
        {"cvss": 7.5},
        {"cvss": 9.8},
        {"cvss": 5.0},
        {"cvss": "N/A"}
    ]
    
    max_score = enricher._get_max_cvss(cves)
    assert max_score == 9.8


def test_enrich_finding_empty_database():
    """Test enrichment with no database loaded."""
    from src.core.cve_enrichment import CVEEnricher
    
    enricher = CVEEnricher(Path("nonexistent.json"))
    enricher.cve_data = {}  # Empty database
    
    finding = {"section": "SQL Injection"}
    enriched = enricher.enrich_finding(finding)
    
    # Should return original finding
    assert enriched == finding
