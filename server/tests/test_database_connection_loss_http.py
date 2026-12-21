"""A lost database connection answers 503 database_unavailable (aweb-aegq.4.17).

When Postgres drops the service's connections (a backend kill, a restart, a
server in recovery), a request answered 500, logged as an unhandled ASGI
exception and again as a decompression fault. It now answers what an
exhausted pool answers: 503 {"detail": {"code": "database_unavailable",
"retryable": true}} with Retry-After: 1, which clients retry. A statement
timeout and a client-side data error are not connection loss and answer as
before.
"""

from __future__ import annotations

import asyncio
import json
import logging

import asyncpg
import pytest
import pytest_asyncio
from pgdbm import AsyncDatabaseManager, DatabaseConfig
from test_dashboard_privacy import TEAM, _request, privacy_stack
from test_messages_http import _signed_team_headers

from aweb.connection_scope import ConnectionScopeMiddleware
from aweb.embedding import OutboxRecoveryOwnership


@pytest_asyncio.fixture
async def stack(shared_test_pool, monkeypatch):
    # No background maintenance loop: the only backend that waits on the
    # test's lock is then the request's own.
    async with privacy_stack(
        shared_test_pool, monkeypatch, outbox_recovery=OutboxRecoveryOwnership.HOST
    ) as env:
        yield env


UNAVAILABLE = {"detail": {"code": "database_unavailable", "retryable": True}}


async def _terminated_mid_statement(dsn, table, send):
    """Send a request and terminate its backend while its statement runs.

    A control connection holds table exclusively, so the request's first read
    of it waits on the lock; that waiting backend is the request's own, and it
    is terminated as a kill terminates it, mid-statement.
    """
    control = await asyncpg.connect(dsn)
    try:
        lock = control.transaction()
        await lock.start()
        await control.execute(f"LOCK TABLE aweb.{table} IN ACCESS EXCLUSIVE MODE")
        request = asyncio.create_task(send())
        waiting = None
        for _ in range(500):
            waiting = await control.fetchval(
                """
                SELECT pid FROM pg_stat_activity
                WHERE datname = current_database() AND pid <> pg_backend_pid()
                  AND wait_event_type = 'Lock'
                """
            )
            if waiting is not None or request.done():
                break
            await asyncio.sleep(0.01)
        assert waiting is not None, f"the request never waited on {table}"
        assert await control.fetchval("SELECT pg_terminate_backend($1)", waiting)
        await lock.rollback()
        return await request
    finally:
        await control.close()


def _unhandled(records):
    return [
        r
        for r in records
        if "Exception in ASGI application" in r.getMessage()
        or "decompression boundary" in r.getMessage()
    ]


@pytest.mark.asyncio
async def test_a_request_on_a_lost_connection_answers_503_database_unavailable(
    stack,
    shared_test_database,
    caplog,
):
    env = stack
    healthy = await _request(env, "alice", "GET", "/v1/conversations")
    assert healthy.status_code == 200, healthy.text
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        response = await _terminated_mid_statement(
            shared_test_database.dsn,
            "agents",
            lambda: _request(env, "alice", "GET", "/v1/conversations"),
        )
    assert response.status_code == 503, response.text
    assert response.json() == UNAVAILABLE
    assert response.headers["retry-after"] == "1"
    assert not _unhandled(caplog.records), [r.getMessage() for r in caplog.records]
    named = [r for r in caplog.records if "database_unavailable" in r.getMessage()]
    assert len(named) == 1, [r.getMessage() for r in caplog.records]


@pytest.mark.asyncio
async def test_a_team_key_read_on_a_lost_connection_answers_503_not_a_registry_error(
    stack,
    shared_test_database,
    caplog,
):
    """The team key's admitted pin is read from teams inside the registry
    adapter's catch-all; a lost connection there is not a registry fault."""
    env = stack
    actor = env.actors["bob"]

    def stream():
        return env.client.get(
            "/v1/events/stream",
            params={"deadline": "1970-01-01T00:00:00+00:00"},
            headers=_signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate),
        )

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        response = await _terminated_mid_statement(
            shared_test_database.dsn, "teams", stream
        )
    assert response.status_code == 503, response.text
    assert response.json() == UNAVAILABLE
    assert response.headers["retry-after"] == "1"
    messages = [r.getMessage() for r in caplog.records]
    assert not [m for m in messages if "AWID registry dependency" in m], messages
    assert not _unhandled(caplog.records), messages


async def _real_errors(dsn):
    """Errors raised by a real Postgres and driver, bare and through pgdbm."""
    db = AsyncDatabaseManager(
        DatabaseConfig(connection_string=dsn, min_connections=1, max_connections=2)
    )
    await db.connect()
    errors = {}
    try:
        try:
            async with db.transaction() as tx:
                await tx.execute("SET LOCAL statement_timeout = 1")
                await tx.fetch_value("SELECT pg_sleep(1)")
        except asyncpg.QueryCanceledError as exc:
            errors["statement timeout (57014)"] = exc
        try:
            await db.fetch_value("SELECT $1::int", "not a number")
        except Exception as exc:
            assert isinstance(exc.__cause__, asyncpg.DataError)
            errors["data error"] = exc
    finally:
        await db.disconnect()
    victim = await asyncpg.connect(dsn)
    control = await asyncpg.connect(dsn)
    try:
        pid = victim.get_server_pid()
        sleeping = asyncio.create_task(victim.fetchval("SELECT pg_sleep(30)"))
        for _ in range(500):
            if await control.fetchval(
                "SELECT wait_event = 'PgSleep' FROM pg_stat_activity WHERE pid = $1",
                pid,
            ):
                break
            await asyncio.sleep(0.01)
        assert await control.fetchval("SELECT pg_terminate_backend($1)", pid)
        try:
            await sleeping
        except asyncpg.PostgresError as exc:
            errors["terminated backend"] = exc
    finally:
        await control.close()
        await victim.close()
    closed = await asyncpg.connect(dsn)
    await closed.close()
    try:
        await closed.fetchval("SELECT 1")
    except asyncpg.InterfaceError as exc:
        errors["closed connection"] = exc
    return errors


async def _through_connection_scope(error):
    sent = []

    async def inner(scope, receive, send):
        raise error

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    try:
        await ConnectionScopeMiddleware(inner)(
            {"type": "http", "method": "GET", "path": "/", "headers": []},
            receive,
            send,
        )
    except BaseException as raised:
        return raised, sent
    return None, sent


@pytest.mark.asyncio
async def test_only_connection_loss_answers_database_unavailable(shared_test_database):
    errors = await _real_errors(shared_test_database.dsn)
    assert set(errors) == {
        "statement timeout (57014)",
        "data error",
        "terminated backend",
        "closed connection",
    }
    for name in ("statement timeout (57014)", "data error"):
        raised, sent = await _through_connection_scope(errors[name])
        # Unchanged: the error goes on to the framework's 500, as before.
        assert raised is errors[name], name
        assert sent == [], name
    for name in ("terminated backend", "closed connection"):
        raised, sent = await _through_connection_scope(errors[name])
        assert raised is None, (name, raised)
        assert sent[0]["status"] == 503, name
        assert dict(sent[0]["headers"])[b"retry-after"] == b"1", name
        assert json.loads(sent[1]["body"]) == UNAVAILABLE, name
