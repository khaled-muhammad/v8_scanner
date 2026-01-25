"""
Integration test for SQLite Repository

Tests the complete persistence layer with real database.
"""

import pytest
import pytest_asyncio
import os
import tempfile
from src.domain.entities.vulnerability import Vulnerability
from src.domain.value_objects.severity import CRITICAL, HIGH, MEDIUM
from src.infrastructure.persistence import SQLiteVulnerabilityRepository


@pytest_asyncio.fixture
async def repository():
    """Create a temporary database for testing"""
    # Create temp file
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    
    # Create repository
    repo = SQLiteVulnerabilityRepository(path)
    await repo.initialize()
    
    yield repo
    
    # Cleanup
    try:
        os.unlink(path)
    except Exception:
        pass


@pytest.mark.asyncio
async def test_save_and_find_by_id(repository):
    """Test saving and retrieving vulnerability"""
    vuln = Vulnerability.create(
        type="sqli",
        url="http://example.com",
        severity=CRITICAL,
        payload="1' OR '1'='1"
    )
    
    await repository.save(vuln)
    
    found = await repository.find_by_id(vuln.id)
    assert found is not None
    assert found.id == vuln.id
    assert found.type == "sqli"
    assert found.severity == CRITICAL


@pytest.mark.asyncio
async def test_find_by_url(repository):
    """Test finding vulnerabilities by URL"""
    url = "http://testsite.com"
    
    vuln1 = Vulnerability.create(type="sqli", url=url, severity=CRITICAL)
    vuln2 = Vulnerability.create(type="xss", url=url, severity=HIGH)
    vuln3 = Vulnerability.create(type="csrf", url="http://other.com", severity=MEDIUM)
    
    await repository.save(vuln1)
    await repository.save(vuln2)
    await repository.save(vuln3)
    
    results = await repository.find_by_url(url)
    assert len(results) == 2


@pytest.mark.asyncio
async def test_find_by_type(repository):
    """Test finding vulnerabilities by type"""
    vuln1 = Vulnerability.create(type="sqli", url="http://a.com", severity=CRITICAL)
    vuln2 = Vulnerability.create(type="sqli", url="http://b.com", severity=HIGH)
    vuln3 = Vulnerability.create(type="xss", url="http://c.com", severity=MEDIUM)
    
    await repository.save(vuln1)
    await repository.save(vuln2)
    await repository.save(vuln3)
    
    sqli_vulns = await repository.find_by_type("sqli")
    assert len(sqli_vulns) == 2


@pytest.mark.asyncio
async def test_delete(repository):
    """Test deleting vulnerability"""
    vuln = Vulnerability.create(
        type="rce",
        url="http://example.com",
        severity=CRITICAL
    )
    
    await repository.save(vuln)
    deleted = await repository.delete(vuln.id)
    assert deleted is True
    assert await repository.find_by_id(vuln.id) is None


@pytest.mark.asyncio
async def test_count(repository):
    """Test counting vulnerabilities"""
    assert await repository.count() == 0
    
    for i in range(5):
        vuln = Vulnerability.create(
            type="sqli",
            url=f"http://example{i}.com",
            severity=CRITICAL
        )
        await repository.save(vuln)
    
    assert await repository.count() == 5


@pytest.mark.asyncio
async def test_update_existing(repository):
    """Test updating an existing vulnerability"""
    vuln = Vulnerability.create(
        type="sqli",
        url="http://example.com",
        severity=HIGH
    )
    
    await repository.save(vuln)
    vuln.mark_as_verified()
    await repository.save(vuln)
    
    found = await repository.find_by_id(vuln.id)
    assert found.verified is True
