"""POST /v1/messages/conversations/{id}/draft, and message_draft on the event stream."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import pytest_asyncio

import aweb.routes.events as events_module
import aweb.routes.messages as messages_module
from aweb.agent_wake import AgentWakeHub
from aweb.message_draft import MAX_DRAFT_STEP_CHARS, MAX_DRAFT_TEXT_BYTES
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401  (fixture)
from test_inbox_page_reads import _encrypted_mail
from test_messages_http import _signed_team_headers


@pytest_asyncio.fixture
async def draft_app(privacy_app, monkeypatch):  # noqa: F811
    env = privacy_app
    # Nothing but a draft may reach the stream in time: no reconcile reads state.
    monkeypatch.setattr(events_module, "EVENTS_RECONCILE_INTERVAL", 3600.0)
    # The tests send the drafts of one mail back to back; the bound has its own.
    monkeypatch.setattr(messages_module, "MIN_DRAFT_INTERVAL_MS", 1)
    hub = AgentWakeHub(env.redis)
    await hub.start()
    env.app.state.agent_wake_hub = hub
    try:
        yield env
    finally:
        await hub.close()


async def _frames(lines):
    event = None
    async for line in lines:
        if line.startswith("event: "):
            event = line[7:]
        elif line.startswith("data: "):
            yield event, json.loads(line[6:])
            event = None


@asynccontextmanager
async def _events(env, alias):
    """alias's open event stream, as a function that returns its next named event."""
    actor = env.actors[alias]
    deadline = datetime.now(timezone.utc) + timedelta(seconds=60)
    async with env.client.stream(
        "GET",
        "/v1/events/stream",
        params={"deadline": deadline.isoformat()},
        headers=_signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate),
    ) as response:
        assert response.status_code == 200, await response.aread()
        frames = _frames(response.aiter_lines())

        async def next_named(expected, timeout=5.0):
            async with asyncio.timeout(timeout):
                async for name, data in frames:
                    if name == expected:
                        return data
            raise AssertionError(f"stream ended before {expected}")

        await next_named("connected")
        try:
            yield next_named
        finally:
            await frames.aclose()


async def _mail(env, *, sender, to, body="hello", **fields):
    response = await request_as(
        env,
        alias=sender,
        method="POST",
        path="/v1/messages",
        payload={
            "to_did": env.actors[to].did,
            "subject": "a thread",
            "body": body,
            **fields,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _draft(env, *, sender, conversation_id, **payload):
    return await request_as(
        env,
        alias=sender,
        method="POST",
        path=f"/v1/messages/conversations/{conversation_id}/draft",
        payload=payload,
    )


@pytest.mark.asyncio
async def test_a_draft_reaches_the_other_participant_and_is_never_stored(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice", body="what is the plan?")
    conversation_id, message_id = asked["conversation_id"], str(uuid4())

    async with _events(env, "bob") as bob_next, _events(env, "carol") as carol_next:
        first = await _draft(
            env,
            sender="alice",
            conversation_id=conversation_id,
            message_id=message_id,
            in_reply_to=asked["message_id"],
            seq=1,
            kind="thinking",
            text="Reading the plan",
        )
        assert first.status_code == 202, first.text
        assert first.json() == {"status": "accepted"}
        event = await bob_next("message_draft")
        assert event == {
            "type": "message_draft",
            "conversation_id": conversation_id,
            "message_id": message_id,
            "in_reply_to": asked["message_id"],
            "seq": 1,
            "kind": "thinking",
            "text": "Reading the plan",
            "final": False,
            "from_did": env.actors["alice"].did,
            "from_stable_id": None,
        }

        last = await _draft(
            env,
            sender="alice",
            conversation_id=conversation_id,
            message_id=message_id,
            in_reply_to=asked["message_id"],
            seq=2,
            text="The plan is this.",
            final=True,
        )
        assert last.status_code == 202, last.text
        event = await bob_next("message_draft")
        assert (event["seq"], event["kind"], event["text"], event["final"]) == (
            2,
            "text",
            "The plan is this.",
            True,
        )

        # Carol is in the team but not in the thread: no draft is hers.
        with pytest.raises(TimeoutError):
            await carol_next("message_draft", timeout=0.5)

    stored = await env.db.fetch_all(
        "SELECT message_id FROM {{tables.messages}} WHERE conversation_id = $1",
        asked["conversation_id"],
    )
    assert [str(row["message_id"]) for row in stored] == [asked["message_id"]]


@pytest.mark.asyncio
async def test_the_author_does_not_get_its_own_draft(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    async with _events(env, "alice") as alice_next:
        response = await _draft(
            env,
            sender="alice",
            conversation_id=asked["conversation_id"],
            message_id=str(uuid4()),
            in_reply_to=asked["message_id"],
            seq=1,
            text="mine",
        )
        assert response.status_code == 202, response.text
        with pytest.raises(TimeoutError):
            await alice_next("message_draft", timeout=0.5)


@pytest.mark.asyncio
async def test_the_event_names_the_authenticated_sender_not_the_body(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    response = await _draft(
        env,
        sender="alice",
        conversation_id=asked["conversation_id"],
        message_id=str(uuid4()),
        in_reply_to=asked["message_id"],
        seq=1,
        text="x",
        from_did=env.actors["bob"].did,
    )
    assert response.status_code == 422, response.text


@pytest.mark.asyncio
async def test_only_a_participant_may_draft(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    payload = dict(
        message_id=str(uuid4()), in_reply_to=asked["message_id"], seq=1, text="x"
    )
    outsider = await _draft(
        env, sender="carol", conversation_id=asked["conversation_id"], **payload
    )
    unknown = await _draft(env, sender="alice", conversation_id=str(uuid4()), **payload)
    assert outsider.status_code == 404, outsider.text
    assert unknown.status_code == 404, unknown.text
    assert outsider.json() == unknown.json()


@pytest.mark.asyncio
async def test_a_draft_answers_a_mail_of_its_conversation(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    other = await _mail(env, sender="bob", to="carol")
    response = await _draft(
        env,
        sender="alice",
        conversation_id=asked["conversation_id"],
        message_id=str(uuid4()),
        in_reply_to=other["message_id"],
        seq=1,
        text="x",
    )
    assert response.status_code == 422, response.text
    assert "in_reply_to" in response.json()["detail"]


@pytest.mark.asyncio
async def test_a_sent_mail_has_no_more_drafts(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    message_id = str(uuid4())
    payload = dict(
        conversation_id=asked["conversation_id"],
        message_id=message_id,
        in_reply_to=asked["message_id"],
        text="The answer.",
    )
    assert (await _draft(env, sender="alice", seq=1, **payload)).status_code == 202
    sent = await _mail(
        env,
        sender="alice",
        to="bob",
        body="The answer.",
        message_id=message_id,
        conversation_id=asked["conversation_id"],
    )
    assert sent["message_id"] == message_id
    assert sent["conversation_id"] == asked["conversation_id"]
    late = await _draft(env, sender="alice", seq=2, **payload)
    assert late.status_code == 409, late.text
    # A program matches the code; the sentence is the one the released stream
    # bridge matches, unchanged.
    assert late.json()["detail"] == {
        "code": "mail_already_sent",
        "message": "This mail is sent: it has no more drafts",
    }


@pytest.mark.asyncio
async def test_a_reader_knows_what_a_draft_is_from_its_kind(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    conversation_id, message_id = asked["conversation_id"], str(uuid4())
    steps = [
        ("received", ""),
        ("thinking_started", ""),
        ("model_thinking", "The question is about the plan."),
        ("thinking", "Reading the plan"),
        ("text", "The plan is"),
        # A step of work with a tool, in the author's words, or with none; the
        # mark that follows says that the model thinks about its result.
        ("step", "List the agents and their status"),
        ("thinking_started", ""),
        ("step", ""),
        ("step", "\u00e9" * MAX_DRAFT_STEP_CHARS),
    ]
    async with _events(env, "bob") as bob_next:
        for seq, (kind, text) in enumerate(steps, start=1):
            response = await _draft(
                env,
                sender="alice",
                conversation_id=conversation_id,
                message_id=message_id,
                in_reply_to=asked["message_id"],
                seq=seq,
                kind=kind,
                text=text,
            )
            assert response.status_code == 202, response.text
            event = await bob_next("message_draft")
            assert (event["seq"], event["kind"], event["text"], event["final"]) == (
                seq,
                kind,
                text,
                False,
            )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fields",
    [
        {"seq": 0},
        {"kind": "tool"},
        {"kind": "received", "text": "x"},
        {"kind": "thinking_started", "text": "", "final": True},
        {"kind": "step", "text": "List the agents", "final": True},
        {"kind": "step", "text": "", "final": True},
        {"kind": "step", "text": "\u00e9" * (MAX_DRAFT_STEP_CHARS + 1)},
        {"kind": "step", "text": "List the agents\nand more"},
        {"kind": "step", "text": "List\tthe agents"},
        {"kind": "step", "text": "List \x1b[31mthe agents"},
        {"kind": "step", "text": "List\u2028the agents"},
        {"text": "x" * (MAX_DRAFT_TEXT_BYTES + 1)},
        {"message_id": "not-a-uuid"},
        {"in_reply_to": None},
    ],
)
async def test_a_malformed_draft_is_refused(draft_app, fields):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    payload = {
        "message_id": str(uuid4()),
        "in_reply_to": asked["message_id"],
        "seq": 1,
        "text": "x",
        **fields,
    }
    response = await _draft(
        env, sender="alice", conversation_id=asked["conversation_id"], **payload
    )
    assert response.status_code == 422, response.text


@pytest.mark.asyncio
async def test_without_redis_the_server_says_so(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    redis, env.app.state.redis = env.app.state.redis, None
    try:
        response = await _draft(
            env,
            sender="alice",
            conversation_id=asked["conversation_id"],
            message_id=str(uuid4()),
            in_reply_to=asked["message_id"],
            seq=1,
            text="x",
        )
    finally:
        env.app.state.redis = redis
    assert response.status_code == 503, response.text


@pytest.mark.asyncio
async def test_a_sender_drafts_one_mail_at_most_once_an_interval(
    draft_app, monkeypatch
):
    env = draft_app
    monkeypatch.setattr(messages_module, "MIN_DRAFT_INTERVAL_MS", 60_000)
    asked = await _mail(env, sender="bob", to="alice")
    payload = dict(
        conversation_id=asked["conversation_id"],
        in_reply_to=asked["message_id"],
        text="x",
    )
    message_id = str(uuid4())
    first = await _draft(env, sender="alice", message_id=message_id, seq=1, **payload)
    assert first.status_code == 202, first.text
    # The bound is checked before the conversation is read: a sender cannot
    # choose how often each draft costs the server a read and a publish.
    again = await _draft(env, sender="alice", message_id=message_id, seq=2, **payload)
    assert again.status_code == 429, again.text
    # It is per sender and per mail: another mail, or another sender, goes on.
    other = await _draft(env, sender="alice", message_id=str(uuid4()), seq=1, **payload)
    assert other.status_code == 202, other.text
    theirs = await _draft(env, sender="bob", message_id=message_id, seq=1, **payload)
    assert theirs.status_code == 202, theirs.text


@pytest.mark.asyncio
async def test_a_mail_outside_the_conversation_does_not_decide_a_draft(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    # Bob writes to Carol: Alice is not in that conversation.
    elsewhere = await _mail(env, sender="bob", to="carol")
    response = await _draft(
        env,
        sender="alice",
        conversation_id=asked["conversation_id"],
        message_id=elsewhere["message_id"],
        in_reply_to=asked["message_id"],
        seq=1,
        text="x",
    )
    # Whether a message ID exists in a conversation Alice cannot read is not
    # hers to learn: the draft is decided by her own conversation only.
    assert response.status_code == 202, response.text


@pytest.mark.asyncio
async def test_a_sender_is_bounded_across_its_mails(draft_app, monkeypatch):
    env = draft_app
    # One window for the whole test: no window boundary can fall between drafts.
    monkeypatch.setattr(messages_module, "MAX_SENDER_DRAFTS_PER_WINDOW", 2)
    monkeypatch.setattr(messages_module, "SENDER_DRAFT_WINDOW_SECONDS", 60)
    asked = await _mail(env, sender="bob", to="alice")
    payload = dict(
        conversation_id=asked["conversation_id"],
        in_reply_to=asked["message_id"],
        seq=1,
        text="x",
    )
    # A new message ID for every draft escapes the per-mail hold, not this one.
    for _ in range(2):
        accepted = await _draft(env, sender="alice", message_id=str(uuid4()), **payload)
        assert accepted.status_code == 202, accepted.text
    held = await _draft(env, sender="alice", message_id=str(uuid4()), **payload)
    assert held.status_code == 429, held.text
    theirs = await _draft(env, sender="bob", message_id=str(uuid4()), **payload)
    assert theirs.status_code == 202, theirs.text


@pytest.mark.asyncio
async def test_a_thread_that_holds_an_encrypted_mail_has_no_drafts(draft_app):
    env = draft_app
    asked = await _mail(env, sender="bob", to="alice")
    conversation_id = asked["conversation_id"]
    sealed = await _encrypted_mail(env, conversation_id)
    # A plaintext mail in the thread does not make the thread plain.
    plain = await _mail(
        env, sender="bob", to="alice", body="and this?", conversation_id=conversation_id
    )

    async with _events(env, "bob") as bob_next:
        for in_reply_to in (plain["message_id"], str(sealed)):
            response = await _draft(
                env,
                sender="alice",
                conversation_id=conversation_id,
                message_id=str(uuid4()),
                in_reply_to=in_reply_to,
                seq=1,
                text="server-readable",
            )
            assert response.status_code == 409, response.text
            assert response.json()["detail"] == {
                "code": "encrypted_conversation_no_drafts",
                "message": "An encrypted conversation has no live drafts",
            }
        # Nothing was forwarded to the other participant.
        with pytest.raises(TimeoutError):
            await bob_next("message_draft", timeout=0.5)
