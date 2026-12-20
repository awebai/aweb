"""Live drafts: the buffer of one stream, and their channels on the wake hub.

The hub tests run against the real Redis, as the wake tests do.
"""

from __future__ import annotations

import asyncio
import json
import os
from uuid import uuid4

import pytest
import pytest_asyncio
from redis.asyncio import Redis

from aweb.agent_wake import AgentWakeHub, did_wake_key, send_agent_wakes
from aweb.grant_streams import agent_event_allowed
from aweb.message_draft import (
    MAX_PENDING_DRAFTS,
    DraftBuffer,
    draft_channel,
    publish_message_draft,
)

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")


def _draft(message_id: str = "m1", seq: int = 1, **fields) -> dict:
    return {
        "type": "message_draft",
        "conversation_id": "c1",
        "message_id": message_id,
        "in_reply_to": "m0",
        "seq": seq,
        "kind": "text",
        "text": "so far",
        "final": False,
        **fields,
    }


def test_buffer_keeps_only_the_newest_draft_of_each_mail():
    buffer = DraftBuffer()
    assert buffer.add(json.dumps(_draft(seq=1, text="a")))
    assert buffer.add(json.dumps(_draft(seq=3, text="abc")))
    assert not buffer.add(json.dumps(_draft(seq=2, text="ab")))
    assert not buffer.add(json.dumps(_draft(seq=3, text="other")))
    assert buffer.add(json.dumps(_draft("m2", seq=1, text="x")))
    assert [(d["message_id"], d["text"]) for d in buffer.take()] == [
        ("m1", "abc"),
        ("m2", "x"),
    ]
    assert buffer.take() == ()


def test_buffer_keeps_the_newest_text_and_the_newest_status_of_a_mail_apart():
    # A status leaves the mail so far as it is: a slow reader still gets the
    # newest text, beside the newest status (docs/mail-and-chat.md).
    buffer = DraftBuffer()
    assert buffer.add(json.dumps(_draft(seq=1, text="The plan")))
    assert buffer.add(json.dumps(_draft(seq=2, kind="step", text="List agents")))
    assert buffer.add(json.dumps(_draft(seq=3, kind="thinking_started", text="")))
    assert not buffer.add(json.dumps(_draft(seq=2, kind="received", text="")))
    assert sorted((d["kind"], d["seq"]) for d in buffer.take()) == [
        ("text", 1),
        ("thinking_started", 3),
    ]


@pytest.mark.parametrize(
    "data",
    [
        "not json",
        "[]",
        json.dumps({"kinds": ["mail"]}),
        json.dumps(_draft(seq="1")),
        json.dumps(_draft(seq=True)),
        json.dumps(_draft(message_id=7)),
    ],
)
def test_buffer_refuses_what_is_not_a_draft(data):
    buffer = DraftBuffer()
    assert not buffer.add(data)
    assert buffer.take() == ()


def test_buffer_is_bounded_and_forgets_the_oldest_mail_first():
    # The oldest mail's draft goes without a trace, by design: a draft is
    # content in transit, never state. Nothing refers to it, and that mail's
    # next draft, or its final signed mail, replaces it whole.
    buffer = DraftBuffer()
    for index in range(MAX_PENDING_DRAFTS + 2):
        assert buffer.add(json.dumps(_draft(f"m{index}")))
    held = [d["message_id"] for d in buffer.take()]
    assert held == [f"m{index}" for index in range(2, MAX_PENDING_DRAFTS + 2)]


def test_a_grant_reads_drafts_with_the_scope_that_reads_mail():
    class _Grant:
        def __init__(self, *scopes):
            self.scopes = scopes

    class _Identity:
        def __init__(self, grant):
            self.grant = grant

    assert agent_event_allowed(_Identity(None), _draft())
    assert agent_event_allowed(_Identity(_Grant("mail.read")), _draft())
    assert not agent_event_allowed(_Identity(_Grant("events.read")), _draft())


@pytest_asyncio.fixture
async def redis():
    async with Redis.from_url(REDIS_URL, decode_responses=True) as client:
        yield client


@pytest_asyncio.fixture
async def hub(redis):
    hub = AgentWakeHub(redis)
    await hub.start()
    yield hub
    await hub.close()


def _did_key() -> str:
    return did_wake_key(f"did:key:z6Mk{uuid4().hex}")


async def _next_batch(subscription, timeout=2.0):
    await asyncio.wait_for(subscription.wait(), timeout)
    return subscription.take()


@pytest.mark.asyncio
async def test_hub_hands_a_stream_the_drafts_published_to_its_keys(redis, hub):
    key, other = _did_key(), _did_key()
    async with hub.subscribe([key], draft_keys=[key]) as subscription:
        await publish_message_draft(redis, [other], _draft("elsewhere"))
        await publish_message_draft(redis, [key, key], _draft(seq=1, text="He"))
        await publish_message_draft(redis, [key], _draft(seq=2, text="Hello"))
        await asyncio.sleep(0.2)
        batch = await _next_batch(subscription)
    assert batch.kinds == set()
    assert batch.resync is False
    assert [(d["message_id"], d["seq"], d["text"]) for d in batch.drafts] == [
        ("m1", 2, "Hello")
    ]


@pytest.mark.asyncio
async def test_a_stream_without_draft_keys_gets_no_draft(redis, hub):
    key = _did_key()
    async with hub.subscribe([key]) as subscription:
        await publish_message_draft(redis, [key], _draft())
        await asyncio.sleep(0.2)
        assert subscription.take().drafts == ()


@pytest.mark.asyncio
async def test_drafts_and_wakes_of_one_key_stay_apart(redis, hub):
    key = _did_key()
    async with hub.subscribe([key], draft_keys=[key]) as subscription:
        await send_agent_wakes(redis, {key: ["mail"]})
        await publish_message_draft(redis, [key], _draft())
        await asyncio.sleep(0.2)
        batch = await _next_batch(subscription)
    assert batch.kinds == {"mail"}
    assert batch.resync is False
    assert [d["message_id"] for d in batch.drafts] == ["m1"]


@pytest.mark.asyncio
async def test_an_unreadable_draft_is_dropped_and_asks_for_no_resync(redis, hub):
    key = _did_key()
    async with hub.subscribe([key], draft_keys=[key]) as subscription:
        await redis.publish(draft_channel(key), "not json")
        await asyncio.sleep(0.2)
        batch = subscription.take()
    assert batch.drafts == ()
    assert batch.resync is False


def test_each_draft_kind_has_its_line_for_readers():
    # The kinds are a closed list in one place; the reader's contract names
    # each of them, so a new kind cannot ship without saying what a reader
    # may show for it.
    from pathlib import Path

    from aweb.message_draft import DRAFT_KINDS

    docs = Path(__file__).resolve().parents[2] / "docs" / "mail-and-chat.md"
    rows = {
        line.split("|")[1].strip().strip("`")
        for line in docs.read_text(encoding="utf-8").splitlines()
        if line.startswith("| `") and line.count("|") == 5
    }
    assert set(DRAFT_KINDS) <= rows, set(DRAFT_KINDS) - rows
