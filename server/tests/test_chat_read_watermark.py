"""The per-reader read watermark's invariants (aweb-aeby, D3(d)).

A participant's read state is a watermark, every incoming message at or below
it read, plus the exact reads above it. These tests hold it to the exact read
set: no unread message left means the session is not pending; a send and a
mark-read serialise on the session row; and the counts are today's through a
mixed sequence of exact reads, range reads, own messages and waits.
"""

import asyncio
from uuid import uuid4

import pytest

from aweb.messaging.chat import (
    ensure_session,
    get_pending_conversations,
    mark_messages_read,
    mark_messages_read_up_to,
)
from aweb.messaging.chat_storage import store_chat

READER = "did:key:reader"
OTHER = "did:key:other"


class _Product:
    def __init__(self, db):
        self._db = db

    def get_manager(self, name):
        assert name == "aweb"
        return self._db


async def _session(db):
    return await ensure_session(
        _Product(db),
        team_id=None,
        participant_rows=[
            {"did": READER, "alias": "reader"},
            {"did": OTHER, "alias": "other"},
        ],
        created_by=READER,
        session_id=uuid4(),
    )


async def _send(db, session_id, sender=OTHER, body="m", hang_on=False):
    return (
        await store_chat(
            _Product(db),
            session_id=session_id,
            sender_did=sender,
            body=body,
            hang_on=hang_on,
        )
    )["message_id"]


async def _pending(db) -> dict:
    rows = await get_pending_conversations(_Product(db), participant_did=READER)
    return {row["session_id"]: row["unread_count"] for row in rows}


async def _state(db, session_id) -> tuple[int, int]:
    row = await db.fetch_one(
        "SELECT read_through_seq, last_incoming_seq FROM {{tables.chat_participants}}"
        " WHERE session_id = $1 AND did = $2",
        session_id,
        READER,
    )
    return row["read_through_seq"], row["last_incoming_seq"]


@pytest.mark.asyncio
async def test_no_unread_left_means_not_pending_past_an_own_message(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db)
    latest = None
    for _ in range(3):
        latest = await _send(db, session_id)
    await mark_messages_read_up_to(
        _Product(db),
        session_id=session_id,
        participant_did=READER,
        up_to_message_id=str(latest),
    )
    await _send(db, session_id, sender=READER, body="mine")

    watermark, last_incoming = await _state(db, session_id)
    assert watermark >= last_incoming
    assert await _pending(db) == {}


@pytest.mark.asyncio
async def test_no_unread_left_means_not_pending_once_an_exact_read_fills_the_last_gap(
    aweb_cloud_db,
):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db)
    first, second, third = [await _send(db, session_id) for _ in range(3)]
    product = _Product(db)

    await mark_messages_read(
        product,
        session_id=session_id,
        participant_did=READER,
        message_ids=[str(first), str(third)],
    )
    assert await _pending(db) == {str(session_id): 1}

    await mark_messages_read(
        product,
        session_id=session_id,
        participant_did=READER,
        message_ids=[str(second)],
    )
    watermark, last_incoming = await _state(db, session_id)
    assert watermark >= last_incoming
    assert await _pending(db) == {}
    # The exact reads now under the watermark are gone: it holds them.
    assert (
        await db.fetch_value(
            "SELECT count(*) FROM {{tables.chat_message_reads}} WHERE session_id = $1",
            session_id,
        )
        == 0
    )


@pytest.mark.asyncio
async def test_a_send_landing_during_mark_read_stays_unread(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db)
    latest = None
    for _ in range(3):
        latest = await _send(db, session_id)
    held = asyncio.Event()
    release = asyncio.Event()

    async def send_held_open():
        # A send that has taken the session row and not yet committed.
        async with db.transaction() as tx:
            await tx.execute(
                "INSERT INTO {{tables.chat_messages}} (session_id, from_did, from_alias, body)"
                " VALUES ($1, $2, 'other', 'late')",
                session_id,
                OTHER,
            )
            held.set()
            await release.wait()

    sending = asyncio.create_task(send_held_open())
    await held.wait()
    marking = asyncio.create_task(
        mark_messages_read_up_to(
            _Product(db),
            session_id=session_id,
            participant_did=READER,
            up_to_message_id=str(latest),
        )
    )
    await asyncio.sleep(0.3)
    # Mark-read waits for the send's lock on the session row.
    assert not marking.done()
    release.set()
    await sending
    marked = await marking

    assert marked["messages_marked"] == 3
    assert await _pending(db) == {str(session_id): 1}


@pytest.mark.asyncio
async def test_counts_through_a_mixed_sequence_are_the_exact_read_counts(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    product = _Product(db)
    session_id = await _session(db)
    sid = str(session_id)

    m1 = await _send(db, session_id)
    m2 = await _send(db, session_id)
    assert await _pending(db) == {sid: 2}

    # An exact read of the later one: one unread, below it.
    marked = await mark_messages_read(
        product, session_id=session_id, participant_did=READER, message_ids=[str(m2)]
    )
    assert (marked["messages_marked"], await _pending(db)) == (1, {sid: 1})

    # Own messages never count, at either side of the watermark.
    await _send(db, session_id, sender=READER, body="mine")
    m3 = await _send(db, session_id, hang_on=True)
    assert await _pending(db) == {sid: 2}

    # A range read up to m1 covers m1 only; m2 was already read.
    marked = await mark_messages_read_up_to(
        product, session_id=session_id, participant_did=READER, up_to_message_id=str(m1)
    )
    assert (marked["messages_marked"], await _pending(db)) == (1, {sid: 1})

    # Reading again what is read marks nothing.
    marked = await mark_messages_read(
        product,
        session_id=session_id,
        participant_did=READER,
        message_ids=[str(m1), str(m2)],
    )
    assert (marked["messages_marked"], await _pending(db)) == (0, {sid: 1})

    # A range read past everything leaves nothing pending.
    marked = await mark_messages_read_up_to(
        product, session_id=session_id, participant_did=READER, up_to_message_id=str(m3)
    )
    assert (marked["messages_marked"], await _pending(db)) == (1, {})
