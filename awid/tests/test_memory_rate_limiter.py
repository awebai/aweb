"""The default in-process limiter keeps each window's count until that window ends."""

from __future__ import annotations

import pytest

from awid.ratelimit import MemoryFixedWindowRateLimiter

EPOCH = 1_767_225_600


@pytest.fixture
def clock(monkeypatch):
    # Time is this counter's only input; the limiter itself runs unchanged.
    # A real epoch matters: window ids of different lengths differ by orders
    # of magnitude, as they do in production. 2026-01-01T00:00Z, on the hour.
    now = [float(EPOCH)]
    monkeypatch.setattr("awid.ratelimit.time.time", lambda: now[0])
    return now


@pytest.mark.asyncio
async def test_a_minute_bucket_prune_keeps_an_hourly_count(clock):
    # did_register allows 10 an hour; a cheap minute-bucket read once a minute
    # must not reset it.
    limiter = MemoryFixedWindowRateLimiter()
    first = await limiter.hit(
        bucket="did_register", key="ip", limit=1, window_seconds=3600
    )
    assert first.allowed

    clock[0] = EPOCH + 61.0
    await limiter.hit(bucket="did_key", key="ip", limit=60, window_seconds=60)
    second = await limiter.hit(
        bucket="did_register", key="ip", limit=1, window_seconds=3600
    )

    assert not second.allowed
    assert second.reset_epoch_seconds == first.reset_epoch_seconds == EPOCH + 3600


@pytest.mark.asyncio
async def test_a_prune_drops_only_windows_that_have_ended(clock):
    limiter = MemoryFixedWindowRateLimiter()
    await limiter.hit(bucket="did_register", key="ip", limit=1, window_seconds=3600)
    await limiter.hit(bucket="did_key", key="ip", limit=60, window_seconds=60)

    clock[0] = EPOCH + 3601.0
    after = await limiter.hit(
        bucket="did_key", key="other", limit=60, window_seconds=60
    )

    assert after.allowed
    # Both earlier windows ended, so the prune left only the new count.
    assert list(limiter._counts) == ["did_key:other"]
    again = await limiter.hit(
        bucket="did_register", key="ip", limit=1, window_seconds=3600
    )
    assert again.allowed
