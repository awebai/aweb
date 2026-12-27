"""An event stream that follows its cursor reads the journal when something
moved, and only then; what a lost wake would have told it is still found.

The real stack, as test_agent_wake_recovery.py has it for a stream without a
cursor. A mail whose wake never arrived is written with its journal row, outside
any wake scope.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
import pytest_asyncio

import aweb.routes.events as events_routes
from aweb.agent_wake import did_wake_key, wake_mark
from aweb.recipient_changes import (
    append_change_targets,
    did_change_targets,
    read_recipient_changes,
)
from request_signing import team_auth
from test_agent_wake_latency import _send_mail, wake_app  # noqa: F401
from test_agent_wake_recovery import _insert_unread_mail
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401

__all__ = ["privacy_app", "wake_app"]

RECONCILE = 0.2


@asynccontextmanager
async def connected(env, alias, after):
    """alias's stream after a cursor, once it has said its position."""
    actor = env.actors[alias]
    async with env.client.stream(
        "GET",
        "/v1/events/stream",
        params={
            "deadline": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            "after": after,
        },
        auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
        timeout=None,
    ) as response:
        assert response.status_code == 200
        events: asyncio.Queue = asyncio.Queue()

        async def read():
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    events.put_nowait(json.loads(line[6:]))

        reader = asyncio.create_task(read())
        try:
            async with asyncio.timeout(30):
                while (event := await events.get()).get("type") != "cursor":
                    pass
            yield events, event["cursor"]
        finally:
            reader.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await reader


@pytest_asyncio.fixture
async def bob(wake_app, monkeypatch):  # noqa: F811
    monkeypatch.setattr(events_routes, "EVENTS_RECONCILE_INTERVAL", RECONCILE)
    env = wake_app
    env.bobs_mail = wake_mark(did_wake_key(env.actors["bob"].did), "mail")
    env.reads = asyncio.Queue()

    async def read(*args):
        page = await read_recipient_changes(*args)
        env.reads.put_nowait(page)
        return page

    monkeypatch.setattr(events_routes, "read_recipient_changes", read)
    return env


async def _silent_mail(env):
    message_id = await _insert_unread_mail(env)
    async with env.db.transaction() as tx:
        await append_change_targets(
            tx, did_change_targets([env.actors["bob"].did], "mail", UUID(message_id))
        )
    return message_id


async def _next_mail(events, timeout=5.0):
    async with asyncio.timeout(timeout):
        while (event := await events.get()).get("type") != "actionable_mail":
            pass
    return event["message_id"]


@pytest.mark.asyncio
async def test_a_counter_that_moved_is_read_though_its_wake_was_lost(bob):
    async with connected(bob, "bob", "") as (events, _):
        sent = await _silent_mail(bob)
        await bob.redis.incr(bob.bobs_mail)
        assert await _next_mail(events) == sent


@pytest.mark.asyncio
async def test_nothing_moved_reads_nothing_and_loses_nothing(bob):
    async with connected(bob, "bob", "") as (events, _):
        # The stream reads once more after it has said its position.
        await asyncio.wait_for(bob.reads.get(), 5)
        silent = await _silent_mail(bob)
        with pytest.raises(TimeoutError):
            await _next_mail(events, timeout=6 * RECONCILE)
        assert bob.reads.empty()
        # The next wake brings both, in their order.
        announced = (await _send_mail(bob))["message_id"]
        assert [await _next_mail(events), await _next_mail(events)] == [
            silent,
            announced,
        ]


@pytest.mark.asyncio
async def test_a_counter_that_is_gone_is_read(bob):
    """Redis started anew: not to know is never "nothing moved"."""
    await bob.redis.incr(bob.bobs_mail)
    async with connected(bob, "bob", "") as (events, _):
        sent = await _silent_mail(bob)
        await bob.redis.delete(bob.bobs_mail)
        assert await _next_mail(events) == sent


@pytest.mark.asyncio
async def test_a_redis_that_cannot_be_asked_leaves_postgres_to_be_read(
    bob, monkeypatch
):
    async with connected(bob, "bob", "") as (events, _):

        async def unreachable(*_):
            raise ConnectionError("redis is away")

        monkeypatch.setattr(events_routes, "read_wake_marks", unreachable)
        sent = await _silent_mail(bob)
        assert await _next_mail(events) == sent
