"""Standalone AWID shutdown closes its PostgreSQL pool even if Redis close raises.

The real standalone lifespan, on a real PostgreSQL database and Redis.
"""

from __future__ import annotations

import asyncio
import os

import asyncpg
import pytest
from redis.asyncio import Redis

from awid_service.main import create_app


async def _sessions(observer) -> set[int]:
    rows = await observer.fetch(
        """
        SELECT pid FROM pg_stat_activity
        WHERE datname = current_database() AND pid <> pg_backend_pid()
        """
    )
    return {row["pid"] for row in rows}


async def _wait_until_gone(observer, pids: set[int]) -> set[int]:
    """The sessions among pids still open once they stop closing, at most 5s."""
    left = pids
    try:
        async with asyncio.timeout(5):
            while left := pids & await _sessions(observer):
                await asyncio.sleep(0.05)
    except TimeoutError:
        pass
    return left


@pytest.mark.asyncio
@pytest.mark.parametrize("redis_close_raises", [False, True])
async def test_shutdown_leaves_no_database_session(
    monkeypatch, test_db_factory, redis_close_raises
):
    database = await test_db_factory.create_db(suffix="awid_shutdown")
    dsn = database.config.get_dsn()
    monkeypatch.setenv("AWID_DATABASE_URL", dsn)
    monkeypatch.setenv(
        "AWID_REDIS_URL", os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    )
    closed: list[Redis] = []
    close = Redis.aclose

    async def close_then_raise(self, *args, **kwargs):
        await close(self, *args, **kwargs)
        closed.append(self)
        if redis_close_raises:
            raise RuntimeError("redis close failed after closing")

    monkeypatch.setattr(Redis, "aclose", close_then_raise)

    observer = await asyncpg.connect(dsn)
    try:
        before = await _sessions(observer)
        app = create_app()
        lifespan = app.router.lifespan_context(app)
        await lifespan.__aenter__()
        pool_sessions = await _sessions(observer) - before
        assert pool_sessions, "the lifespan opened no database session"

        if redis_close_raises:
            with pytest.raises(RuntimeError, match="redis close failed after closing"):
                await lifespan.__aexit__(None, None, None)
        else:
            await lifespan.__aexit__(None, None, None)

        assert len(closed) == 1
        assert await _wait_until_gone(observer, pool_sessions) == set()
    finally:
        await observer.close()
