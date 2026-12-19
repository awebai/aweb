"""Opening continuity and delivery independence for participant mail hints."""

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest
from redis.exceptions import ConnectionError

from aweb.messaging.mail_changes import MAX_PENDING, MailChangeHub, mail_change_scope
from aweb.routes import mail_changes as route
from test_coordination_state_http import request_as
from test_events_http import privacy_app

__all__ = ["privacy_app"]


@pytest.fixture
def opening(monkeypatch):
    clock = SimpleNamespace(now=10.0)
    monkeypatch.setattr(route, "elapsed", lambda: clock.now)
    identity = SimpleNamespace(team_id="team:test", did_aw="did:aw:test")
    actor_id, message_id, conversation_id = uuid4(), uuid4(), uuid4()
    key = mail_change_scope(identity.team_id, str(actor_id), identity.did_aw)
    hub = MailChangeHub(None, "https://mail.test")
    hub._listening = True

    async def attributed(_, caller, actor, message):
        assert (caller, actor, message) == (identity, actor_id, message_id)
        return conversation_id

    async def local(*_args):
        return None

    monkeypatch.setattr(route, "_attributed_conversation", attributed)
    monkeypatch.setattr(route, "_local_reason", local)

    @asynccontextmanager
    async def open_stream(reason=None):
        waiting, finish = asyncio.Event(), asyncio.Event()

        async def status(*_args):
            waiting.set()
            await finish.wait()
            return clock.now, reason

        monkeypatch.setattr(route, "_fresh_status", status)
        stream = route._changes(
            None,
            None,
            hub,
            identity,
            actor_id,
            "test",
            "team",
            "https://issuer.test",
            15,
        )
        first = asyncio.create_task(anext(stream))
        try:
            await asyncio.wait_for(waiting.wait(), 2)
            yield first, finish, stream
        finally:
            finish.set()
            await asyncio.gather(first, return_exceptions=True)
            await stream.aclose()
            assert hub._stream_count == 0
            assert not hub._subscribers

    return SimpleNamespace(
        clock=clock,
        key=key,
        hub=hub,
        open_stream=open_stream,
        message_id=message_id,
        conversation_id=conversation_id,
    )


async def _assert_live(opening):
    async with opening.open_stream() as (first, finish, stream):
        finish.set()
        assert await asyncio.wait_for(first, 2) == "event: ready\ndata: {}\n\n"
        opening.hub._dispatch(f"{opening.key}:{opening.message_id}")
        expected = (
            'event: mail_change\ndata: {"message_id": "'
            + str(opening.message_id)
            + '", "conversation_id": "'
            + str(opening.conversation_id)
            + '"}\n\n'
        )
        assert await asyncio.wait_for(anext(stream), 2) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["listener", "overflow", "deadline"])
async def test_mail_change_opening_withholds_ready_after_loss(opening, fault):
    async with opening.open_stream() as (first, finish, _):
        if fault == "listener":
            opening.hub._end_subscriptions()
        elif fault == "overflow":
            for _ in range(MAX_PENDING + 1):
                opening.hub._dispatch(f"{opening.key}:{uuid4()}")
        else:
            opening.clock.now = 15
        finish.set()
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(first, 2)
    opening.clock.now = 10
    await _assert_live(opening)


@pytest.mark.asyncio
async def test_mail_change_opening_preserves_terminal_authorization(opening):
    async with opening.open_stream("team_membership_not_current") as (
        first,
        finish,
        stream,
    ):
        opening.hub._end_subscriptions()
        finish.set()
        assert await asyncio.wait_for(first, 2) == route.grant_terminal_sse(
            "team_membership_not_current"
        )
        with pytest.raises(StopAsyncIteration):
            await anext(stream)


@pytest.mark.asyncio
async def test_passive_redis_publication_failure_preserves_committed_mail(
    privacy_app, monkeypatch
):
    env = privacy_app
    hub = MailChangeHub(env.redis, str(env.client.base_url))
    monkeypatch.setattr(env.app.state, "mail_change_hub", hub, raising=False)
    attempted = asyncio.Event()
    original = env.redis.publish

    async def publish(channel, data):
        if channel == hub._channel:
            attempted.set()
            raise ConnectionError("test passive publication failure")
        return await original(channel, data)

    monkeypatch.setattr(env.redis, "publish", publish)
    hub.start()
    try:
        sent = await request_as(
            env,
            alias="alice",
            method="POST",
            path="/v1/messages",
            payload={
                "to_agent_id": str(env.actors["bob"].id),
                "subject": "Committed despite passive publication failure",
                "body": "Still here.",
            },
        )
        assert sent.status_code == 200, sent.text
        await asyncio.wait_for(attempted.wait(), 3)
        receipt = sent.json()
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
        await hub.close()


@pytest.mark.asyncio
async def test_status_sharing_is_limited_to_the_waiting_batch():
    hub = MailChangeHub(None, "https://mail.test")
    budget = hub.authority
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
        await hub.close()
