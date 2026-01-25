import asyncio
import types

import pytest

from src.main import scan_main


class DummyCursor:
    def __init__(self):
        self._rows = []

    def execute(self, sql, *args):
        if sql.strip().lower().startswith("select"):
            self._rows = []
        return None

    def fetchall(self):
        return list(self._rows)


class DummyConn:
    def __init__(self):
        self.closed = False

    def cursor(self):
        return DummyCursor()

    def execute(self, *_, **__):
        return None

    def commit(self):
        return None

    def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_db_connection_closed_on_success(monkeypatch):
    dummy = DummyConn()

    def fake_init_db(*_args, **_kwargs):
        print("FAKE INIT_DB")
        return dummy

    monkeypatch.setattr("src.main.init_db", fake_init_db)
    assert scan_main.__globals__["init_db"] is fake_init_db
    # stub heavy operations
    async def noop_async(*args, **kwargs):
        return []

    def noop(*args, **kwargs):
        return None

    monkeypatch.setattr("src.main.scan_single_target", noop_async)
    monkeypatch.setattr("src.core.bac.BACScanner.scan", noop_async)
    monkeypatch.setattr(
        "src.services.advanced_web_scanner.AdvancedWebScanner.scan", noop_async
    )
    monkeypatch.setattr(
        "src.services.network_scanner.NetworkScanner.scan", noop_async
    )
    monkeypatch.setattr("src.services.report.generate_html_report", noop)
    monkeypatch.setattr("src.services.report.generate_pdf_report", noop)

    await scan_main("https://example.com", "quick")
    print("closed?", dummy.closed)
    assert dummy.closed is True


@pytest.mark.asyncio
async def test_db_connection_closed_on_exception(monkeypatch):
    dummy = DummyConn()

    def fake_init_db(*_args, **_kwargs):
        print("FAKE INIT_DB")
        return dummy

    async def bad_scan(self):
        raise RuntimeError("forced failure")

    monkeypatch.setattr("src.main.init_db", fake_init_db)
    assert scan_main.__globals__["init_db"] is fake_init_db
    # stub heavy parts but force network scan to fail
    async def noop_async(*args, **kwargs):
        return []

    def noop(*args, **kwargs):
        return None

    monkeypatch.setattr("src.main.scan_single_target", noop_async)
    monkeypatch.setattr("src.core.bac.BACScanner.scan", noop_async)
    monkeypatch.setattr(
        "src.services.advanced_web_scanner.AdvancedWebScanner.scan", noop_async
    )
    monkeypatch.setattr(
        "src.services.network_scanner.NetworkScanner.scan", bad_scan
    )
    monkeypatch.setattr("src.services.report.generate_html_report", noop)
    monkeypatch.setattr("src.services.report.generate_pdf_report", noop)

    await scan_main("https://example.com", "quick")
    print("closed?", dummy.closed)
    assert dummy.closed is True