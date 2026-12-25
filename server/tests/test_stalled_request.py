"""The report of a stalled request names what it waited for."""

from __future__ import annotations

import asyncio
import time
import warnings
from urllib.parse import urlsplit

import httpx
import pytest
from stalled_request import OBSERVER, RequestStalled, StallReportingClient
from test_dashboard_privacy import privacy_app  # noqa: F401

__all__ = ["privacy_app"]

pytestmark = pytest.mark.asyncio


@pytest.fixture
def slow_routes(privacy_app, shared_test_database):
    env = privacy_app
    env.pool, env.dsn = shared_test_database.pool, shared_test_database.dsn

    async def waits_for_a_lock():
        async with env.db.transaction() as tx:
            await tx.execute("SELECT pg_advisory_xact_lock(4711)")

    async def blocks_the_loop():
        time.sleep(2)

    async def blocks_the_loop_later():
        await asyncio.sleep(1)
        time.sleep(3)

    async def answers_late():
        await asyncio.sleep(2)

    for route in (
        waits_for_a_lock,
        blocks_the_loop,
        blocks_the_loop_later,
        answers_late,
    ):
        env.app.add_api_route(f"/__stall/{route.__name__}", route)
    return env


def _client(env, *, limit, look_at, dsn=None):
    return StallReportingClient(
        base_url=str(env.client.base_url),
        timeout=limit,
        pool=env.pool,
        dsn=dsn or env.dsn,
        look_at=look_at,
    )


async def test_a_wait_for_a_lock_names_the_route_and_who_holds_it(slow_routes):
    env = slow_routes
    client = _client(env, limit=2.0, look_at=0.5)
    async with env.db.transaction() as holder, client:
        await holder.execute("SELECT pg_advisory_xact_lock(4711)")
        pid = await holder.fetch_value("SELECT pg_backend_pid()")
        with pytest.raises(httpx.ReadTimeout) as stalled:
            await client.get("/__stall/waits_for_a_lock")
    [said] = stalled.value.__notes__
    assert "GET /__stall/waits_for_a_lock had no answer in 2.0 s" in said
    assert "waits_for_a_lock" in said.split("--- tasks", 1)[1]
    assert f"'blocked_by': [{pid}]" in said
    assert "pg_advisory_xact_lock(4711)" in said
    assert "'backend_type': 'checkpointer'" in said


# These two answer after two seconds, far from the look at one and the limit at 20.
async def test_a_blocked_loop_shows_what_blocks_it(slow_routes):
    async with _client(slow_routes, limit=20.0, look_at=0.05) as client:
        with pytest.warns(RequestStalled) as warned:
            await client.get("/__stall/blocks_the_loop")
    [said] = [str(w.message) for w in warned if w.category is RequestStalled]
    look = said.split("--- the loop's thread", 1)[1].split("\n---", 1)[0]
    assert "time.sleep(2)" in look


async def test_a_loop_blocked_after_the_first_look_is_seen_at_the_limit(slow_routes):
    """The answer and the limit are both due when the loop goes on: either is seen."""
    async with _client(slow_routes, limit=2.0, look_at=0.1) as client:
        with warnings.catch_warnings(record=True) as warned:
            warnings.simplefilter("always")
            try:
                await client.get("/__stall/blocks_the_loop_later")
                said = str(warned[-1].message)
            except httpx.ReadTimeout as stalled:
                [said] = stalled.__notes__
    first, second = said.split("--- the loop's thread")[1:3]
    assert "time.sleep(3)" not in first.split("\n---", 1)[0]
    assert "time.sleep(3)" in second.split("\n---", 1)[0]


async def test_a_database_that_does_not_answer_does_not_hold_the_timeout(slow_routes):
    """The report's own connection is cut off after its first statement."""
    env, port = slow_routes, urlsplit(slow_routes.dsn).port
    answering = asyncio.Event()
    answering.set()

    async def pump(reader, writer, *, stops):
        while data := await reader.read(65536):
            if stops and b"pg_stat_activity" in data:
                answering.clear()
            if answering.is_set():
                writer.write(data)

    async def relay(reader, writer):
        up_reader, up_writer = await asyncio.open_connection("localhost", port)
        try:
            async with asyncio.TaskGroup() as pumps:
                pumps.create_task(pump(up_reader, writer, stops=False))
                await pump(reader, up_writer, stops=True)
                up_writer.close()
        finally:
            writer.close()

    server = await asyncio.start_server(relay, "127.0.0.1", 0)
    relayed = env.dsn.replace(
        urlsplit(env.dsn).netloc.rsplit("@", 1)[-1],
        f"127.0.0.1:{server.sockets[0].getsockname()[1]}",
    )
    started = time.monotonic()
    async with env.db.transaction() as holder:
        await holder.execute("SELECT pg_advisory_xact_lock(4711)")
        # No first look: the one report is the one that the timeout waits for.
        client = _client(env, limit=1.0, look_at=100, dsn=relayed)
        async with client, asyncio.timeout(20):
            with pytest.raises(httpx.ReadTimeout) as stalled:
                await client.get("/__stall/waits_for_a_lock")
        took = time.monotonic() - started
    assert "not read: TimeoutError" in stalled.value.__notes__[0]
    # The limit, one reading's budget of two seconds, and room for a busy machine.
    assert took < 8
    async with asyncio.timeout(10):
        while await env.db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1"
            " AND datname = current_database()",
            OBSERVER,
        ):
            await asyncio.sleep(0.05)
    server.close()


async def test_a_late_answer_is_a_warning_and_a_quick_one_is_not(slow_routes, recwarn):
    async with _client(slow_routes, limit=20.0, look_at=0.05) as client:
        with pytest.warns(RequestStalled, match="answers_late"):
            assert (await client.get("/__stall/answers_late")).status_code == 200
    # The stack's own client looks after four seconds.
    await slow_routes.client.get("/health")
    assert not [w for w in recwarn if w.category is RequestStalled]
