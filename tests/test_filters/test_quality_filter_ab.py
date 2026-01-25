from src.filters.quality_filter import QualityFilter


def test_quality_filter_ab_counts():
    settings = object()
    qf = QualityFilter(settings)
    data = {
        "links": [
            "https://e.com/",
            "https://e.com/assets/app.css",
            "https://e.com/assets/app.js",
            "https://e.com/images/a.png",
            "https://e.com/login",
            "https://e.com/",
        ],
        "forms": [
            {"action": "https://e.com/login", "method": "post", "inputs": []},
            {"action": "https://e.com/login", "method": "post", "inputs": []},
        ],
        "inputs": [
            {"name": "q", "source": "/search"},
            {"name": "q", "source": "/search"},
        ],
    }

    before_links = len(data["links"])
    after = qf.filter(data)
    after_links = len(after["links"])

    assert after_links < before_links