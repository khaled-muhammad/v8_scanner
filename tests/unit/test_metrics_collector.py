import asyncio
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest

from src.utils.metrics import MetricsCollector  # noqa: E402


@pytest.mark.asyncio
async def test_metrics_collector_records_samples():
    collector = MetricsCollector()

    async with collector.measure("xss.scan") as sample:
        await asyncio.sleep(0)
        sample.response_size = 2048

    snapshot = await collector.snapshot()
    stats = snapshot["xss.scan"]

    assert stats["count"] == 1
    assert stats["avg_kb"] == pytest.approx(2.0)
    assert stats["avg_ms"] >= 0


@pytest.mark.asyncio
async def test_metrics_collector_reset():
    collector = MetricsCollector()

    await collector.record("test", 0.01, response_size=1024)
    assert await collector.snapshot()

    collector.reset()
    assert await collector.snapshot() == {}
