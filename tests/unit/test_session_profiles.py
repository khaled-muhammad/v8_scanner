import json
from types import SimpleNamespace

from src.services.session_manager import SessionManager
from tools.session_harvester.config import default_output_path, slugify_target


def test_session_manager_applies_profile(tmp_path):
    profile_path = tmp_path / "sample.session.json"
    profile_data = {
        "headers": {"User-Agent": "Mozilla/5.0", "Accept": "text/html"},
        "cookies": [
            {
                "name": "sessionid",
                "value": "abc123",
                "domain": "example.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
            }
        ],
    }
    profile_path.write_text(json.dumps(profile_data), encoding="utf-8")

    settings = SimpleNamespace(
        auto_apply_session_profile=True,
        session_profile_name="sample",
        session_profiles_dir=str(tmp_path),
        BASE_DIR=str(tmp_path),
        custom_headers={},
        authentication={},
        proxies=None,
    )

    manager = SessionManager(base_url="https://example.com")
    manager.apply_external_session_data(settings)

    assert manager.headers["User-Agent"] == "Mozilla/5.0"
    assert any(cookie["name"] == "sessionid" for cookie in manager.cookies)


def test_slugify_and_default_output_path(tmp_path):
    target = "https://example.com/login"
    slug = slugify_target(target)
    assert slug == "example.com_login"
    output = default_output_path(tmp_path, target)
    assert slug in output.name
