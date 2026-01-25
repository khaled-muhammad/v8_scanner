import os
import sqlite3
from pathlib import Path

from click.testing import CliRunner

from src.cli.core.state_manager import StateManager


def test_db_persistence(tmp_path, monkeypatch):
    # Enable DB backend via environment variable
    monkeypatch.setenv('V8CLI_USE_DB', '1')

    state_dir = tmp_path / 'state'
    # Instantiate a fresh StateManager pointed at tmp dir
    sm = StateManager(state_dir=state_dir)

    # Ensure DB file created
    db_file = state_dir / 'state.db'
    assert db_file.exists(), 'DB file was not created'

    # Add a history record
    rec = {
        'id': 'test123',
        'target': 'https://example.test',
        'profile': 'quick',
        'timestamp': 'now',
        'status': 'completed',
        'findings_count': 0,
        'report_path': None,
    }
    sm.add_to_history(type('R', (), rec))  # pass a dataclass-like object

    # Add a favorite
    fav = {'timeout': 5, 'note': 'db test'}
    sm.save_favorite('fav1', fav)

    # Directly query the SQLite DB to confirm entries
    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM scan_history WHERE record_id = ?", ('test123',))
    count = cur.fetchone()[0]
    assert count == 1

    cur.execute("SELECT name, data FROM favorites WHERE name = ?", ('fav1',))
    row = cur.fetchone()
    assert row is not None
    assert row[0] == 'fav1'
    assert 'timeout' in row[1]
    conn.close()
