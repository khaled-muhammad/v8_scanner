import pytest
from click.testing import CliRunner

from src.cli.core.cli_app import cli


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(cli, ['--help'])
    assert result.exit_code == 0
    assert 'V8 Scanner' in result.output
