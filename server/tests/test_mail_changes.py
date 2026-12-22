"""Passive delivery survives a lost wake and retains its transport deadline."""

import asyncio
from types import SimpleNamespace
from uuid import UUID

import pytest
from redis.exceptions import ConnectionError

from aweb.agent_wake import did_wake_key
from aweb.live_authority import elapsed
from aweb.resource_startup import start_agent_wakes, stop_agent_wakes
from aweb.messaging.mail_changes import MailChangeReadBudget
from aweb.recipient_changes import read_change_heads, read_recipient_changes
from aweb.routes.mail_changes import _MailChangeResponse, _attributed_conversation
from awid.identity_observation import IdentityKind
from messaging_actor_support import admit_privacy_actor
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM
from test_events_http import privacy_app
from test_thread_state_delivery import _send_followup, _signed_followup

__all__ = ["privacy_app"]


@pytest.mark.asyncio
@pytest.mark.parametrize("stalled", [True, False], ids=["stalled", "healthy"])
async def test_mail_change_response_deadline_bounds_transport(stalled):
    closed = asyncio.Event()
    ready = asyncio.Event()
    release = asyncio.Event()
    delivered = []

    async def frames():
        try:
            yield "event: ready\ndata: {}\n\n"
            yield 'event: cursor\ndata: {"cursor": "position"}\n\n'
            await asyncio.Future()
        finally:
            closed.set()

    async def send(message):
        if message.get("body", b"").startswith(b"event: ready\n"):
            ready.set()
            if stalled:
                await release.wait()
        delivered.append(message)

    async def receive():
        await asyncio.Future()

    response = _MailChangeResponse(frames(), elapsed() + 0.25)
    task = asyncio.create_task(
        response({"type": "http", "asgi": {"spec_version": "2.3"}}, receive, send)
    )
    try:
        await asyncio.wait_for(ready.wait(), 1)
        await asyncio.wait_for(task, 1)
        assert closed.is_set()
        if stalled:
            assert [message["type"] for message in delivered] == ["http.response.start"]
        else:
            assert delivered[1]["body"] == b"event: ready\ndata: {}\n\n"
            assert delivered[2]["body"].startswith(b"event: cursor\n")
            assert delivered[-1] == {
                "type": "http.response.body",
                "body": b"",
                "more_body": False,
            }
    finally:
        release.set()
        await task


@pytest.mark.asyncio
async def test_passive_redis_publication_failure_preserves_committed_mail(
    privacy_app,
    monkeypatch,
):
    env = privacy_app
    actor = env.actors["bob"]
    db = env.db
    # Exact local-actor delivery. The registry/test server and Postgres are real;
    # only the writer's Redis transport fails.
    positions = await read_change_heads(db, ["did:" + actor.did])
    attempted = asyncio.Event()
    await start_agent_wakes(env.app, env.redis)
    try:
        publisher_redis = env.app.state.agent_wake_publisher._redis
        original = publisher_redis.pipeline

        def pipeline(*args, **kwargs):
            commands = original(*args, **kwargs)

            async def fail():
                attempted.set()
                raise ConnectionError("test wake publication failure")

            monkeypatch.setattr(commands, "execute", fail)
            return commands

        monkeypatch.setattr(publisher_redis, "pipeline", pipeline)
        sent = await request_as(
            env,
            alias="alice",
            method="POST",
            path="/v1/messages",
            payload={
                "to_agent_id": str(actor.id),
                "subject": "Committed despite wake publication failure",
                "body": "Still here.",
            },
        )
        assert sent.status_code == 200, sent.text
        await asyncio.wait_for(attempted.wait(), 3)
        receipt = sent.json()
        page = await read_recipient_changes(db, positions)
        assert not page.reset
        assert any(row.item_id == UUID(receipt["message_id"]) for row in page.changes)
        received = await request_as(
            env,
            alias="bob",
            method="GET",
            path=f"/v1/messages/{receipt['message_id']}",
        )
        assert received.status_code == 200, received.text
        assert received.json()["message_id"] == receipt["message_id"]
        assert received.json()["body"] == "Still here."
    finally:
        await stop_agent_wakes(env.app)


@pytest.mark.asyncio
async def test_status_sharing_is_limited_to_the_waiting_batch():
    budget = MailChangeReadBudget()
    key = ("https://issuer.test", "team:test", "team-key", "certificate", "fingerprint")
    started = asyncio.Event()
    finish = asyncio.Event()
    reads = 0

    async def read():
        nonlocal reads
        reads += 1
        observation = reads
        started.set()
        await finish.wait()
        return observation

    try:
        first = asyncio.create_task(budget.observe(key, read))
        second = asyncio.create_task(budget.observe(key, read))
        await asyncio.wait_for(started.wait(), 2)
        assert reads == 1
        # After acquisition starts, the old observation is no longer joinable.
        await asyncio.sleep(0.05)
        later = asyncio.create_task(budget.observe(key, read))
        await asyncio.sleep(0)
        finish.set()
        first_result, second_result, later_result = await asyncio.wait_for(
            asyncio.gather(first, second, later), 3
        )
        assert first_result == second_result
        assert first_result[1] == 1
        assert later_result[1] == 2
        assert later_result[0] > first_result[0]
    finally:
        await budget.close()


@pytest.mark.asyncio
async def test_a_read_queued_behind_one_same_team_read_is_served():
    # Two people's streams on one team ask at the same moment: the team pace
    # holds the second read for a second, which must not refuse it.
    budget = MailChangeReadBudget()
    issuer, team = "https://issuer.test", "team:test"

    async def read():
        return "active"

    try:
        for _ in range(5):
            first = asyncio.create_task(
                budget.observe((issuer, team, "key", "alice", "fp-a"), read)
            )
            second = asyncio.create_task(
                budget.observe((issuer, team, "key", "bob", "fp-b"), read)
            )
            (a_began, _), (b_began, _) = await asyncio.wait_for(
                asyncio.gather(first, second), 5
            )
            assert b_began - a_began >= 1
            await asyncio.sleep(1)
    finally:
        await budget.close()


@pytest.mark.asyncio
async def test_a_read_queued_behind_two_same_team_reads_is_refused():
    budget = MailChangeReadBudget()
    issuer, team = "https://issuer.test", "team:test"

    async def read():
        return "active"

    try:
        reads = [
            asyncio.create_task(budget.observe((issuer, team, "key", who, who), read))
            for who in ("alice", "bob", "carol")
        ]
        results = await asyncio.wait_for(
            asyncio.gather(*reads, return_exceptions=True), 5
        )
        assert [isinstance(r, TimeoutError) for r in results] == [False, False, True]
    finally:
        await budget.close()


@pytest.mark.asyncio
async def test_mail_signed_to_a_persons_id_reaches_their_participant_stream(
    privacy_app,
):
    # An agent writes to a person by stable ID, as `aweb mail send --to-did`
    # and every agent's `mail resolve` and `mail reopen` do. The ID route
    # stores no recipient actor; the person's participant stream must still
    # hear the mail and the signed notices, for the person's one actor.
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    key = did_wake_key(person.stable_id)
    positions = await read_change_heads(env.db, [key])
    sent = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/messages",
        payload={
            "to_stable_id": person.stable_id,
            "subject": "Schedule",
            "body": "Tomorrow?",
        },
    )
    assert sent.status_code == 200, sent.text
    conversation = sent.json()["conversation_id"]
    stored = [sent.json()["message_id"]]
    for act, body in (("resolve", "Resolved."), ("reopen", "Reopened.")):
        notice = _signed_followup(env, conversation, act={"act": act}, body=body)
        replied = await _send_followup(env, notice)
        assert replied.status_code == 200, replied.text
        stored.append(replied.json()["message_id"])
    unread = await request_as(
        env, alias="bob", method="GET", path="/v1/messages/inbox?unread_only=true"
    )
    assert unread.status_code == 200, unread.text
    assert [m["message_id"] for m in unread.json()["messages"]] == stored[:1]

    page = await read_recipient_changes(env.db, positions)
    passive = [
        (change.item_id, change.conversation_id, change.team_id, change.actor_id)
        for change in page.changes
        if change.kind == "passive_mail"
    ]
    assert passive == [
        (UUID(message), UUID(conversation), TEAM, person.id) for message in stored
    ]
    # The stream's own recheck admits each one for that actor, and no other.
    identity = SimpleNamespace(team_id=TEAM, did_aw=person.stable_id)
    for message in stored:
        assert await _attributed_conversation(
            env.infra, identity, person.id, UUID(message)
        ) == UUID(conversation)
        assert (
            await _attributed_conversation(
                env.infra, identity, env.actors["carol"].id, UUID(message)
            )
            is None
        )
