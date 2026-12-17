"""Deterministic controls for continuity during passive mail stream opening."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest

from aweb.routes import mail_change_proof as proof


class OpeningListener:
    def add_termination_listener(self, callback):
        self.terminated = callback

    def remove_termination_listener(self, callback):
        assert self.terminated is callback
        self.terminated = None

    async def add_listener(self, channel, callback):
        self.channel = channel
        self.received = callback

    async def remove_listener(self, channel, callback):
        assert self.channel == channel and self.received is callback
        self.received = None

    def lose(self):
        self.terminated(self)

    def notify(self, message_id):
        self.received(self, 771, self.channel, str(message_id))


@pytest.fixture
def opening(monkeypatch):
    clock = SimpleNamespace(now=datetime(2030, 1, 1, tzinfo=timezone.utc))
    monkeypatch.setattr(proof, "datetime", SimpleNamespace(now=lambda _: clock.now))
    monkeypatch.setattr(proof, "_QUEUE_SIZE", 2)
    listeners = []
    identity = SimpleNamespace(
        team_id="team:test", did_aw="did:aw:test", agent_id=str(uuid4())
    )
    message, conversation = uuid4(), uuid4()

    class Database:
        def get_manager(self, schema):
            assert schema == "aweb"
            return self

        @asynccontextmanager
        async def acquire(self):
            listener = OpeningListener()
            listeners.append(listener)
            try:
                yield listener
            finally:
                assert listener.received is None and listener.terminated is None
                listener.released = True

    database = Database()

    async def attributed_people(db, message_id, *, team_id, did_aw, agent_id):
        assert db is database
        assert (message_id, team_id, did_aw, agent_id) == (
            message,
            identity.team_id,
            identity.did_aw,
            UUID(identity.agent_id),
        )
        return [{"conversation_id": conversation}]

    monkeypatch.setattr(proof, "attributed_people", attributed_people)

    @asynccontextmanager
    async def start(*, reason=None):
        waiting, finish = asyncio.Event(), asyncio.Event()

        async def standing(_request, _db, checked):
            assert checked is identity
            waiting.set()
            await finish.wait()
            return reason

        monkeypatch.setattr(proof, "_terminal_reason", standing)
        deadline = clock.now + timedelta(seconds=5)
        stream = proof._changes(None, database, identity, deadline)
        first = asyncio.create_task(anext(stream))
        try:
            await asyncio.wait_for(waiting.wait(), 2)
            yield first, listeners[-1], finish, deadline, stream
        finally:
            finish.set()
            await asyncio.gather(first, return_exceptions=True)
            await stream.aclose()

    return SimpleNamespace(
        clock=clock, start=start, message=message, conversation=conversation
    )


async def _positive_open(opening):
    async with opening.start() as (first, listener, finish, _, stream):
        finish.set()
        assert await asyncio.wait_for(first, 2) == "event: ready\ndata: {}\n\n"
        listener.notify(opening.message)
        hint = await asyncio.wait_for(anext(stream), 2)
        event, data = hint.rstrip("\n").splitlines()
        assert event == "event: mail_change"
        assert json.loads(data.removeprefix("data: ")) == {
            "message_id": str(opening.message),
            "conversation_id": str(opening.conversation),
        }
    assert listener.released


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure", ["listener_lost", "queue_overflow", "deadline_elapsed"]
)
async def test_failed_open_cleans_up_and_reopens_without_a_false_ready(
    opening, failure
):
    async with opening.start() as (first, listener, finish, deadline, _):
        if failure == "listener_lost":
            listener.lose()
        elif failure == "queue_overflow":
            for _ in range(3):
                listener.notify(uuid4())
        else:
            opening.clock.now = deadline
        finish.set()
        try:
            frame = await asyncio.wait_for(first, 2)
        except StopAsyncIteration:
            pass
        else:
            pytest.fail(f"{failure} emitted {frame!r} during opening")
    assert listener.released
    await _positive_open(opening)


@pytest.mark.asyncio
async def test_live_open_delivers_one_ready_then_the_valid_change_and_can_reopen(
    opening,
):
    await _positive_open(opening)
    await _positive_open(opening)


@pytest.mark.asyncio
async def test_open_keeps_terminal_authorization_outcome(opening):
    reason = "team_membership_not_current"
    async with opening.start(reason=reason) as (first, listener, finish, _, stream):
        listener.lose()
        finish.set()
        assert await asyncio.wait_for(first, 2) == proof.grant_terminal_sse(reason)
        with pytest.raises(StopAsyncIteration):
            await anext(stream)
    assert listener.released
