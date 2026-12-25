"""The report of a stalled request names what it waited for."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest
from stalled_request import RequestStalled, StallReportingClient
from test_dashboard_privacy import privacy_app  # noqa: F401

__all__ = ["privacy_app"]

pytestmark = pytest.mark.asyncio


@pytest.fixture
def slow_routes(privacy_app, shared_test_pool):
    env = privacy_app
    env.pool = shared_test_pool

    async def waits_for_a_lock():
        async with env.db.transaction() as tx:
            await tx.execute("SELECT pg_advisory_xact_lock(4711)")

    async def blocks_the_loop():
        time.sleep(1.5)

    async def answers_late():
        await asyncio.sleep(0.9)

    for route in (waits_for_a_lock, blocks_the_loop, answers_late):
        env.app.add_api_route(f"/__stall/{route.__name__}", route)
    return env


def _client(env):
    return StallReportingClient(
        base_url=str(env.client.base_url), timeout=1.0, pool=env.pool
    )


async def test_a_wait_for_a_lock_names_the_route_and_who_holds_it(slow_routes):
    env = slow_routes
    async with env.db.transaction() as holder, _client(env) as client:
        await holder.execute("SELECT pg_advisory_xact_lock(4711)")
        pid = await holder.fetch_value("SELECT pg_backend_pid()")
        with pytest.raises(httpx.ReadTimeout) as stalled:
            await client.get("/__stall/waits_for_a_lock")
    [said] = stalled.value.__notes__
    assert "GET /__stall/waits_for_a_lock had no answer in 1.0 s" in said
    assert "waits_for_a_lock" in said.split("--- tasks", 1)[1]
    assert f"'blocked_by': [{pid}]" in said
    assert "pg_advisory_xact_lock(4711)" in said


async def test_a_blocked_loop_shows_what_blocks_it(slow_routes):
    """The answer is there when the loop goes on, so the client takes it, late."""
    async with _client(slow_routes) as client:
        with pytest.warns(RequestStalled) as warned:
            await client.get("/__stall/blocks_the_loop")
    [said] = [str(w.message) for w in warned if w.category is RequestStalled]
    look = said.split("--- the loop's thread", 1)[1].split("\n---", 1)[0]
    assert "time.sleep(1.5)" in look


async def test_a_late_answer_is_a_warning_and_a_quick_one_is_not(slow_routes, recwarn):
    async with _client(slow_routes) as client:
        await client.get("/health")
        assert not [w for w in recwarn if w.category is RequestStalled]
        with pytest.warns(RequestStalled, match="answers_late"):
            assert (await client.get("/__stall/answers_late")).status_code == 200
