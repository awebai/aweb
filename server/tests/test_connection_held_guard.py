"""The connection-held guard sees a network call made while a connection is held.

aweb-aegq.2.9. These tests give a guard of their own this directory as product
code, so the holders below count as product holders, and run it against a real
Postgres pool, a real Redis and an in-process HTTP peer.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis

import aweb
from aweb.connection_scope import DatabaseManager, connection_scope
from tests.connection_held_guard import ConnectionHeldGuard, Violation, observing

HERE = "tests/test_connection_held_guard.py"
_ROOTS = (Path(aweb.__file__).resolve().parent, Path(__file__).resolve().parent)

_peer = FastAPI()


@_peer.get("/ping")
async def _ping() -> dict[str, str]:
    return {"pong": "yes"}


@pytest.fixture
def db(shared_test_pool):
    return DatabaseManager(pool=shared_test_pool, schema="aweb")


@pytest_asyncio.fixture
async def peer():
    async with AsyncClient(
        transport=ASGITransport(app=_peer), base_url="http://peer.test"
    ) as client:
        yield client


@pytest_asyncio.fixture
async def redis():
    async with Redis.from_url(os.environ["REDIS_URL"]) as client:
        yield client


async def holds_a_transaction_across_http(db, peer):
    async with db.transaction() as tx:
        await tx.execute("SELECT 1")
        await peer.get("/ping")


async def holds_an_acquire_across_redis(db, redis):
    async with db.acquire() as connection:
        await connection.execute("SELECT 1")
        await redis.ping()


async def calls_the_network_between_scoped_statements(db, peer):
    async with connection_scope():
        await db.execute("SELECT 1")
        await peer.get("/ping")
        await db.execute("SELECT 1")


def _observed(guard):
    guard.start()
    return guard


@pytest.mark.asyncio
async def test_a_transaction_held_across_an_http_call_is_recorded(db, peer):
    with observing(_observed(ConnectionHeldGuard(roots=_ROOTS))) as guard:
        await holds_a_transaction_across_http(db, peer)
        found = guard.stop()
    site = f"{HERE}:holds_a_transaction_across_http"
    assert found == [Violation(site, "HTTP GET peer.test/ping", site)]


@pytest.mark.asyncio
async def test_an_acquire_held_across_a_redis_command_is_recorded(db, redis):
    with observing(_observed(ConnectionHeldGuard(roots=_ROOTS))) as guard:
        await holds_an_acquire_across_redis(db, redis)
        found = guard.stop()
    site = f"{HERE}:holds_an_acquire_across_redis"
    assert Violation(site, "Redis command", site) in found


@pytest.mark.asyncio
async def test_a_scope_waiting_between_statements_holds_nothing(db, peer):
    with observing(_observed(ConnectionHeldGuard(roots=_ROOTS))) as guard:
        await calls_the_network_between_scoped_statements(db, peer)
        assert guard.stop() == []


@pytest.mark.asyncio
async def test_an_allowlisted_holder_is_not_recorded(db, peer):
    allowlist = {f"{HERE}:holds_a_transaction_across_http": "aweb-aegq.2.9"}
    with observing(
        _observed(ConnectionHeldGuard(roots=_ROOTS, allowlist=allowlist))
    ) as guard:
        await holds_a_transaction_across_http(db, peer)
        assert guard.stop() == []


@pytest.mark.asyncio
async def test_a_connection_the_test_holds_is_not_a_product_holder(db, peer):
    with observing(_observed(ConnectionHeldGuard())) as guard:
        await holds_a_transaction_across_http(db, peer)
        assert guard.stop() == []
