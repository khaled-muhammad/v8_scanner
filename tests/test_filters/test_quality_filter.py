from src.filters.quality_filter import QualityFilter


def test_quality_filter_basic():
    settings = object()
    qf = QualityFilter(settings)
    crawl_results = {
        "links": [
            "https://example.com/",
            "https://example.com/static/app.js",
            "https://example.com/images/logo.png",
            "https://example.com/",  # duplicate
        ],
        "forms": [
            {"action": "https://example.com/login", "method": "post", "inputs": []},
            {"action": "https://example.com/login", "method": "post", "inputs": []},
        ],
        "inputs": [
            {"name": "q", "source": "/search"},
            {"name": "q", "source": "/search"},
        ],
    }

    filtered = qf.filter(crawl_results)

    assert "https://example.com/static/app.js" not in filtered["links"]
    assert "https://example.com/images/logo.png" not in filtered["links"]
    assert len(filtered["links"]) == 1
    assert len(filtered["forms"]) == 1
    assert len(filtered["inputs"]) == 1