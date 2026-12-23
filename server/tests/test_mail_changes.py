"""Passive delivery survives a lost wake and retains its transport deadline."""

import asyncio
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from redis.exceptions import ConnectionError

from aweb.agent_wake import did_wake_key
from aweb.live_authority import elapsed
from aweb.resource_startup import start_agent_wakes, stop_agent_wakes
from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql
<<<<<<< HEAD
from aweb.messaging.mail_changes import MailChangeReadBudget
=======
>>>>>>> origin/one-organisation
from aweb.messaging.mail_storage import (
    MailAttestation,
    MailRecipient,
    MailSender,
    MailStorageInput,
    PlaintextMailContent,
    _person_actor,
    store_mail,
)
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


async def _thread_with_person(env, person):
    sent = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/messages",
        payload={"to_stable_id": person.stable_id, "subject": "Schedule", "body": "Hi"},
    )
    assert sent.status_code == 200, sent.text
    return sent.json()["conversation_id"]


async def _store_with_no_recipient_actor(env, conversation, did):
    """One mail from alice that names no recipient actor, as alias and ID routes store it."""
    alice = env.actors["alice"]
    stored = await store_mail(
        env.infra,
        message=MailStorageInput(
            local_team_id=TEAM,
            sender=MailSender(did=alice.did, alias="alice", agent_id=str(alice.id)),
            recipient=MailRecipient(did=did),
            content=PlaintextMailContent(subject="Re: Schedule", body="By ID."),
            attestation=MailAttestation(),
            priority="normal",
            conversation_id=conversation,
        ),
    )
    return stored.message_id


async def _passive_changes(env, positions, message_id):
    page = await read_recipient_changes(env.db, positions)
    return [
        change.actor_id
        for change in page.changes
        if change.kind == "passive_mail" and change.item_id == message_id
    ]


class _Rows:
    """A database that answers every read with the given rows."""

    def __init__(self, rows):
        self.rows = rows
        self.reads = 0

    async def fetch_all(self, query, *args):
        self.reads += 1
        return self.rows


@pytest.mark.asyncio
async def test_no_actor_when_the_person_has_two_current_rows_in_the_team():
    # Admission builds one live row for a person in a team, so two rows of
    # one verified stable ID cannot be built through the product here. If
    # they exist, which actor is meant cannot be told: no change names
    # either.
    one, two = uuid4(), uuid4()
    person = "did:aw:2PersonWithTwoRows"
    found = await _person_actor(_Rows([{"agent_id": one}]), team_id=TEAM, did=person)
    assert found == str(one)
    two_rows = _Rows([{"agent_id": one}, {"agent_id": two}])
    assert await _person_actor(two_rows, team_id=TEAM, did=person) is None
    assert await _person_actor(_Rows([]), team_id=TEAM, did=person) is None
    # A recipient that is no stable ID is never looked up.
    key = _Rows([{"agent_id": one}])
    assert await _person_actor(key, team_id=TEAM, did="did:key:z6MkAgent") is None
    assert key.reads == 0


@pytest.mark.asyncio
<<<<<<< HEAD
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


async def _thread_with_person(env, person):
    sent = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/messages",
        payload={"to_stable_id": person.stable_id, "subject": "Schedule", "body": "Hi"},
    )
    assert sent.status_code == 200, sent.text
    return sent.json()["conversation_id"]


async def _store_with_no_recipient_actor(env, conversation, did):
    """One mail from alice that names no recipient actor, as alias and ID routes store it."""
    alice = env.actors["alice"]
    stored = await store_mail(
        env.infra,
        message=MailStorageInput(
            local_team_id=TEAM,
            sender=MailSender(did=alice.did, alias="alice", agent_id=str(alice.id)),
            recipient=MailRecipient(did=did),
            content=PlaintextMailContent(subject="Re: Schedule", body="By ID."),
            attestation=MailAttestation(),
            priority="normal",
            conversation_id=conversation,
        ),
    )
    return stored.message_id


async def _passive_changes(env, positions, message_id):
    page = await read_recipient_changes(env.db, positions)
    return [
        change.actor_id
        for change in page.changes
        if change.kind == "passive_mail" and change.item_id == message_id
    ]


class _Rows:
    """A database that answers every read with the given rows."""

    def __init__(self, rows):
        self.rows = rows
        self.reads = 0

    async def fetch_all(self, query, *args):
        self.reads += 1
        return self.rows


@pytest.mark.asyncio
async def test_no_actor_when_the_person_has_two_current_rows_in_the_team():
    # Admission builds one live row for a person in a team, so two rows of
    # one verified stable ID cannot be built through the product here. If
    # they exist, which actor is meant cannot be told: no change names
    # either.
    one, two = uuid4(), uuid4()
    person = "did:aw:2PersonWithTwoRows"
    found = await _person_actor(_Rows([{"agent_id": one}]), team_id=TEAM, did=person)
    assert found == str(one)
    two_rows = _Rows([{"agent_id": one}, {"agent_id": two}])
    assert await _person_actor(two_rows, team_id=TEAM, did=person) is None
    assert await _person_actor(_Rows([]), team_id=TEAM, did=person) is None
    # A recipient that is no stable ID is never looked up.
    key = _Rows([{"agent_id": one}])
    assert await _person_actor(key, team_id=TEAM, did="did:key:z6MkAgent") is None
    assert key.reads == 0


@pytest.mark.asyncio
=======
>>>>>>> origin/one-organisation
async def test_no_change_for_an_agent_addressed_by_its_stable_id(privacy_app):
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    conversation = await _thread_with_person(env, person)
    agent = await admit_privacy_actor(env, "carol")
    # The agent's row carries its verified stable ID: only the human predicate
    # keeps it out. Its own stream is the event stream, not this one.
    verified = await env.db.fetch_value(
        f"""
        SELECT {verified_identity_field_sql(IdentityProjectionField.STABLE_DID)}
        FROM {{{{tables.agents}}}} WHERE agent_id = $1
        """,
        agent.id,
    )
    assert verified == agent.stable_id
    positions = await read_change_heads(env.db, [did_wake_key(agent.stable_id)])
    message = await _store_with_no_recipient_actor(env, conversation, agent.stable_id)
    assert await _passive_changes(env, positions, message) == []
