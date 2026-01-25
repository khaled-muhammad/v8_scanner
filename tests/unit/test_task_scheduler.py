import asyncio
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest

from src.utils.task_scheduler import AsyncTaskScheduler  # noqa: E402


@pytest.mark.asyncio
async def test_async_task_scheduler_rate_limit(monkeypatch):
    scheduler = AsyncTaskScheduler(default_limit=2)
    await scheduler.configure_rate_limit("group", requests=2, interval=0.5)

    timestamps = []

    async def worker():
        async with scheduler.limit("group"):
            timestamps.append(asyncio.get_event_loop().time())

    await asyncio.gather(*(worker() for _ in range(3)))

    assert len(timestamps) == 3
    assert timestamps[2] - timestamps[0] >= 0.5


@pytest.mark.asyncio
async def test_async_task_scheduler_concurrency_limit():
    scheduler = AsyncTaskScheduler(default_limit=1)

    active = 0
    peak = 0

    async def worker():
        nonlocal active, peak
        async with scheduler.limit("group"):
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1

    await asyncio.gather(worker(), worker())

    assert peak == 1
