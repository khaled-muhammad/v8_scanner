"""
Test configuration and fixtures for V8 Scanner tests.

This module provides common fixtures and configuration for pytest.
"""

import pytest
import asyncio
import tempfile
import json
from pathlib import Path
from typing import Dict, Any

# Import the modules we're testing
from src.exceptions import *
from src.config import ConfigManager


@pytest.fixture
def event_loop():
    """Create an event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def temp_dir():
    """Create a temporary directory for tests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def sample_config_data() -> Dict[str, Any]:
    """Sample configuration data for testing."""
    return {
        "target": "https://test.example.com",
        "output_dir": "test_results",
        "log_file": "test.log",
        "db_path": "test.db",
        "max_depth": 5,
        "concurrency": 10,
    }


@pytest.fixture
def config_file(temp_dir, sample_config_data):
    """Create a temporary config file."""
    config_path = temp_dir / "config.json"
    with open(config_path, 'w') as f:
        json.dump(sample_config_data, f)
    return config_path


@pytest.fixture
def empty_config_file(temp_dir):
    """Create an empty config file."""
    config_path = temp_dir / "empty_config.json"
    config_path.touch()
    return config_path


@pytest.fixture
def invalid_config_file(temp_dir):
    """Create an invalid JSON config file."""
    config_path = temp_dir / "invalid_config.json"
    with open(config_path, 'w') as f:
        f.write("{ invalid json }")
    return config_path


@pytest.fixture
def mock_httpx_client():
    """Mock HTTPX client for testing."""
    class MockResponse:
        def __init__(self, status_code=200, text="", headers=None):
            self.status_code = status_code
            self.text = text
            self.headers = headers or {}
            self.content = text.encode()
    
    class MockClient:
        def __init__(self):
            self.responses = []
            self.call_count = 0
        
        async def get(self, url, **kwargs):
            self.call_count += 1
            if self.responses:
                return self.responses.pop(0)
            return MockResponse()
        
        async def post(self, url, **kwargs):
            self.call_count += 1
            if self.responses:
                return self.responses.pop(0)
            return MockResponse()
        
        def add_response(self, response):
            self.responses.append(response)
    
    return MockClient()
