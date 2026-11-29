"""Chat pending stays bounded by what is pending, not by the reader's read
history (aweb-aeby, D3(d) of the 1M readiness work, the core (aebs)).

One reader gets a read history built through the product: sessions by
``ensure_session``, messages by ``store_chat``, reads by
``mark_messages_read_up_to``. It then gets the same two pending sessions at a
base history and at ten times it, along one dimension at a time. Work is the
shared buffers pending's plan touches, under PostgreSQL's custom plan and its
generic plan. Following the scale harness's growth rule, work that more than
doubles, by more than 8 buffers, across the 10x step is unbounded.

Production's tail is 255 sessions per participant and 388 messages per
session. These sizes are smaller, so the fixture builds through the product in
seconds, and large enough to show the growth.
"""

import json
from uuid import uuid4

import pytest

from aweb.messaging.chat import (
    ensure_session,
    get_pending_conversations,
    mark_messages_read_up_to,
)
from aweb.messaging.chat_storage import store_chat

READER = "did:key:reader"
OTHER = "did:key:other"
BASE_SESSIONS = 20
BASE_MESSAGES = 20
PENDING = 2


class _Product:
    """The aweb manager as the messaging functions take it."""

    def __init__(self, db):
        self._db = db

    def get_manager(self, name):
        assert name == "aweb"
        return self._db


async def seed_history(db, *, sessions: int, messages: int) -> list:
    """``sessions`` two-party chats between the reader and one other agent, each
    with ``messages`` incoming messages the reader has read up to its latest.
    The first ``PENDING`` of them then get one more message, unread. Returns
    their ids."""
    product = _Product(db)
    session_ids = []
    for _ in range(sessions):
        session_id = await ensure_session(
            product,
            team_id=None,
            participant_rows=[
                {"did": READER, "alias": "reader"},
                {"did": OTHER, "alias": "other"},
            ],
            created_by=READER,
            session_id=uuid4(),
        )
        latest = None
        for number in range(messages):
            latest = await store_chat(
                product, session_id=session_id, sender_did=OTHER, body=f"m{number}"
            )
        await mark_messages_read_up_to(
            product,
            session_id=session_id,
            participant_did=READER,
            up_to_message_id=str(latest["message_id"]),
        )
        session_ids.append(session_id)
    for session_id in session_ids[:PENDING]:
        await store_chat(
            product, session_id=session_id, sender_did=OTHER, body="pending"
        )
    for table in (
        "chat_sessions",
        "chat_participants",
        "chat_messages",
        "chat_message_reads",
    ):
        await db.execute("ANALYZE {{tables." + table + "}}")
    return session_ids[:PENDING]


async def _pending_query(did: str) -> tuple[str, tuple]:
    captured = []

    class Capture:
        async def fetch_all(self, query, *args):
            captured.append((query, args))
            return []

    class Capturing:
        def get_manager(self, name):
            return Capture()

    await get_pending_conversations(Capturing(), participant_did=did)
    return captured[0]


def _buffers(plan: dict) -> int:
    return int(plan.get("Shared Hit Blocks", 0)) + int(
        plan.get("Shared Read Blocks", 0)
    )


def _plan(raw) -> dict:
    return (json.loads(raw) if isinstance(raw, str) else raw)[0]["Plan"]


async def _custom_plan(db, query: str, args: tuple) -> dict:
    rows = await db.fetch_all("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query, *args)
    return _plan(rows[0]["QUERY PLAN"])


async def _generic_plan(db, query: str, args: tuple) -> dict:
    """The same query under the generic plan a prepared statement settles on."""
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        statement = await tx.connection.prepare(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + db.prepare_query(query)
        )
        raw = (await statement.fetch(*args))[0]["QUERY PLAN"]
    return _plan(raw)


async def _pending_work(db, *, sessions: int, messages: int) -> tuple[int, int]:
    """Pending's shared buffers under the custom and the generic plan."""
    pending_ids = await seed_history(db, sessions=sessions, messages=messages)
    rows = await get_pending_conversations(_Product(db), participant_did=READER)
    assert sorted(row["session_id"] for row in rows) == sorted(
        str(sid) for sid in pending_ids
    )
    assert all(row["unread_count"] == 1 for row in rows)
    query, args = await _pending_query(READER)
    custom = await _custom_plan(db, query, args)
    generic = await _generic_plan(db, query, args)
    return _buffers(custom), _buffers(generic)


def _bounded(base: int, grown: int) -> bool:
    return grown <= 2 * base or grown - base <= 8


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "grown",
    [
        pytest.param((BASE_SESSIONS * 10, BASE_MESSAGES), id="ten times the sessions"),
        pytest.param((BASE_SESSIONS, BASE_MESSAGES * 10), id="ten times the messages"),
    ],
)
async def test_pending_work_does_not_grow_with_read_history(aweb_cloud_db, grown):
    db = aweb_cloud_db.aweb_db
    base = await _pending_work(db, sessions=BASE_SESSIONS, messages=BASE_MESSAGES)
    await db.execute(
        "TRUNCATE {{tables.chat_sessions}}, {{tables.conversations}} CASCADE"
    )
    sessions, messages = grown
    work = await _pending_work(db, sessions=sessions, messages=messages)

    assert _bounded(base[0], work[0]), ("custom plan", base[0], work[0])
    assert _bounded(base[1], work[1]), ("generic plan", base[1], work[1])
