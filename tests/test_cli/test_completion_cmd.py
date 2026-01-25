import pytest
from click.testing import CliRunner

from src.cli.core.cli_app import cli


def test_completion_bash():
    runner = CliRunner()
    res = runner.invoke(cli, ['completion', 'bash'])
    assert res.exit_code == 0
    # script should contain a shell-specific hint
    assert 'complete' in res.output or 'COMPREPLY' in res.output
