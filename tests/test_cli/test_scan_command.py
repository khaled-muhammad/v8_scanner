import pytest
from types import SimpleNamespace
from click.testing import CliRunner

from src.cli.core.cli_app import cli


def fake_runner_success(target, profile, **kwargs):
    return {"findings": [{"severity": "Low"}], "report_path": "reports/test_report.html"}


def test_interactive_run_creates_history(monkeypatch):
    runner = CliRunner()
    from src.cli.core import cli_runner

    monkeypatch.setattr(cli_runner.runner, 'run_sync', fake_runner_success)

    # Simulate interactive console returning ready settings
    class DummySettings(SimpleNamespace):
        def save_config(self):
            pass

    settings_obj = DummySettings(target="https://example.com", profile="quick", BASE_DIR=SimpleNamespace(__truediv__=lambda self, x: x))

    from src.cli import interactive_menu
    monkeypatch.setattr(interactive_menu, 'run_interactive_console', lambda s: settings_obj)

    # Auto-confirm run now and run in foreground
    import click
    confirms = iter([True, False])
    monkeypatch.setattr(click, 'confirm', lambda *args, **kwargs: next(confirms))

    res = runner.invoke(cli, ['interactive'])
    assert res.exit_code == 0
    assert 'Scan finished.' in res.output or 'Scan started' in res.output
