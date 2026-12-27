"""What a connected agent that does nothing asks of Postgres (aweb-aeld.165).

The real stack; every statement of the process is counted where asyncpg sends it.
The stream's clocks run sixty times as fast, so one second here is an idle minute.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import asyncpg
import pytest
from request_signing import team_auth

import aweb.grant_streams as grant_streams
import aweb.routes.events as events_routes
from test_agent_wake_latency import _send_mail, wake_app  # noqa: F401
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401

__all__ = ["privacy_app", "wake_app"]

AGENTS = 100
MINUTE = 1.0
# What the clients do: a planned close 3.5 to 4 minutes after the open.
REOPENED_EACH_MINUTES = 3.5


@pytest.fixture
def statements(monkeypatch):
    """The first words of each statement sent to Postgres, with how often."""
    sent: Counter[str] = Counter()
    execute = asyncpg.connection.Connection._do_execute

    async def counted(self, query, *args, **kwargs):
        sent[" ".join(query.split())[:110]] += 1
        return await execute(self, query, *args, **kwargs)

    monkeypatch.setattr(asyncpg.connection.Connection, "_do_execute", counted)
    return sent


@asynccontextmanager
async def _connected(env, alias, after):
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


@pytest.mark.asyncio
async def test_an_idle_agent_costs_less_than_a_statement_a_minute(
    wake_app,  # noqa: F811
    statements,
    monkeypatch,
):
    env = wake_app
    monkeypatch.setattr(events_routes, "EVENTS_RECONCILE_INTERVAL", 15 / 60 * MINUTE)
    for module in (grant_streams, events_routes):
        monkeypatch.setattr(
            module, "STREAM_AUTHORITY_RECHECK_SECONDS", 30 / 60 * MINUTE
        )
    async with _connected(env, "bob", "") as (_, cursor):
        pass
    # What a reopened stream asks, its request's own checks included.
    statements.clear()
    async with _connected(env, "bob", cursor):
        await asyncio.sleep(0.1)
        opening = Counter(statements)

    async with contextlib.AsyncExitStack() as streams:
        opened = await asyncio.gather(
            *(
                streams.enter_async_context(_connected(env, "bob", cursor))
                for _ in range(AGENTS)
            )
        )
        await asyncio.sleep(0.2)
        statements.clear()
        await asyncio.sleep(3 * MINUTE)
        idle = Counter(statements)
        # And they are there: a mail reaches each.
        sent = await _send_mail(env)
        async with asyncio.timeout(20):
            for events, _ in opened:
                while (await events.get()).get("message_id") != sent["message_id"]:
                    pass

    per_minute = sum(idle.values()) / 3 / AGENTS
    reopening = sum(opening.values()) / REOPENED_EACH_MINUTES
    report = (
        f"idle {per_minute:.2f} a minute, reopening {sum(opening.values())} each time, "
        f"{reopening:.2f} a minute\nidle, for {AGENTS} agents in 3 minutes:\n"
        + "\n".join(f"  {n:5} {text}" for text, n in idle.most_common())
        + "\none reopening:\n"
        + "\n".join(f"  {n:5} {text}" for text, n in opening.most_common())
    )
    print(report)
    assert per_minute + reopening < 1, report
