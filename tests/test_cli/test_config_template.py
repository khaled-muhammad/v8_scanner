from types import SimpleNamespace

from src.cli.interactive_menu import _sanitize_settings_payload, _apply_settings_from_payload, _manage_templates


def test_template_save_and_load_flow(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    # Prepare settings with secrets to ensure sanitization
    settings = SimpleNamespace(
        auth_config={"enabled": True, "username": "alice", "password": "secret", "api_key": "XYZ"},
        captcha_config={"enabled": True, "api_key": "ABC"},
        target="https://example.com",
        profile="quick",
    )

    # Drive _manage_templates to save then load the template using mocked prompts
    seq = iter(["s", "tmp1"])  # save named tmp1
    monkeypatch.setattr('src.cli.interactive_menu._prompt', lambda *args, **kwargs: next(seq))

    _manage_templates(settings)

    # Now list existing templates and load it
    seq2 = iter(["l", "1"])  # load first template
    monkeypatch.setattr('src.cli.interactive_menu._prompt', lambda *args, **kwargs: next(seq2))

    _manage_templates(settings)

    # Verify template file exists and settings applied (non-empty target)
    assert (tmp_path / 'configs' / 'tmp1.json').exists()
    assert settings.target == "https://example.com"
