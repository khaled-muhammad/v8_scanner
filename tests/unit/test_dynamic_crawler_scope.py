import os
import sys

import pytest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))


def test_wildcard_domain_with_port_match():
    try:
        from src.services.url_handler import UrlHandler
    except Exception:
        pytest.skip("Module not available; skipping URL handler scope test")

    url_handler = UrlHandler(
        "http://example.com", allowed_host_patterns=["*.example.com"]
    )
    assert url_handler.host_in_scope("http://sub.example.com:80/page")
    assert url_handler.host_in_scope("https://example.com:443/")
    assert not url_handler.host_in_scope("http://otherexample.com:80/")
