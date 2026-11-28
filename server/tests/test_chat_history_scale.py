"""Chat pending, the session list and mark-read stay bounded by what is pending,
not by the reader's lifetime history (aweb-aeby, D3(d) of the 1M readiness work).

Each test seeds one reader with a long, fully read history at production's
tail (255 sessions per participant, 388 messages per session) and again at ten
times that, with the same few pending sessions both times, and asserts that the
work does not grow with the history. Work is the shared buffers the plan
touches, under PostgreSQL's custom plan and under its generic plan.
"""

import json
from uuid import uuid4

import pytest

from aweb.messaging.chat import (
    get_pending_conversations,
    mark_messages_read,
    mark_messages_read_up_to,
)

READER = "did:key:reader"
OTHER = "did:key:other"
TAIL_SESSIONS = 255
TAIL_MESSAGES = 388
PENDING = 2
# Ten times the history may cost a little more through deeper index pages and
# a longer sort of the candidates, never in proportion to the history.
GROWTH_ALLOWANCE = 1.5


async def seed_history(db, *, sessions: int, messages: int, pending: int) -> list:
    """``sessions`` two-party chats between the reader and one other agent, each
    with ``messages`` incoming messages the reader has read. ``pending`` of them
    then get one more message the reader has not read. Returns their ids."""
    tag = uuid4().hex
    await db.execute(
        """INSERT INTO {{tables.chat_sessions}} (session_id, created_by)
        SELECT md5($1 || n)::uuid, 'other' FROM generate_series(1, $2::int) n""",
        tag,
        sessions,
    )
    await db.execute(
        """INSERT INTO {{tables.chat_participants}} (session_id, did, alias)
        SELECT md5($1 || n)::uuid, d.did, d.alias
        FROM generate_series(1, $2::int) n
        CROSS JOIN (VALUES ($3, 'reader'), ($4, 'other')) d (did, alias)""",
        tag,
        sessions,
        READER,
        OTHER,
    )
    # The history goes in as one bulk write with the row triggers off, numbered
    # as 048's trigger numbers it. Through the trigger, a million rows each
    # update their session row and take minutes. The pending messages below go
    # through the triggers, as the messages under test.
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL session_replication_role = replica")
        await tx.execute(
            """INSERT INTO {{tables.chat_messages}}
                (session_id, from_did, from_alias, body, created_at, seq)
            SELECT md5($1 || n)::uuid, $3, 'other', 'm' || k,
                   NOW() - INTERVAL '30 days' + (k * INTERVAL '1 second'), k
            FROM generate_series(1, $2::int) n CROSS JOIN generate_series(1, $4::int) k""",
            tag,
            sessions,
            OTHER,
            messages,
        )
        await tx.execute(
            """UPDATE {{tables.chat_sessions}} SET last_seq = $3
            WHERE session_id IN (SELECT md5($1 || n)::uuid FROM generate_series(1, $2::int) n)""",
            tag,
            sessions,
            messages,
        )
    # Read the way a client reads: up to the latest message of each session.
    for row in await db.fetch_all(
        """SELECT DISTINCT ON (session_id) session_id, message_id
        FROM {{tables.chat_messages}} m
        WHERE session_id IN (SELECT md5($1 || n)::uuid FROM generate_series(1, $2::int) n)
        ORDER BY session_id, seq DESC""",
        tag,
        sessions,
    ):
        await _mark_up_to(db, row["session_id"], row["message_id"])
    pending_ids = [
        row["session_id"]
        for row in await db.fetch_all(
            "SELECT md5($1 || n)::uuid AS session_id FROM generate_series(1, $2::int) n",
            tag,
            pending,
        )
    ]
    await db.execute(
        """INSERT INTO {{tables.chat_messages}} (session_id, from_did, from_alias, body)
        SELECT session_id, $2, 'other', 'pending' FROM unnest($1::uuid[]) session_id""",
        pending_ids,
        OTHER,
    )
    for table in (
        "chat_sessions",
        "chat_participants",
        "chat_messages",
        "chat_message_reads",
    ):
        await db.execute("ANALYZE {{tables." + table + "}}")
    return pending_ids


class _Database:
    """The aweb manager as the messaging functions take it."""

    def __init__(self, db):
        self._db = db

    def get_manager(self, name):
        assert name == "aweb"
        return self._db


async def _mark_up_to(db, session_id, message_id) -> dict:
    return await mark_messages_read_up_to(
        _Database(db),
        session_id=session_id,
        participant_did=READER,
        up_to_message_id=str(message_id),
    )


async def _pending_query(did: str) -> tuple[str, tuple]:
    captured = []

    class Capture:
        async def fetch_all(self, query, *args):
            captured.append((query, args))
            return []

    await get_pending_conversations(_Capturing(Capture()), participant_did=did)
    return captured[0]


class _Capturing:
    def __init__(self, manager):
        self._manager = manager

    def get_manager(self, name):
        return self._manager


def _buffers(plan: dict) -> int:
    return int(plan.get("Shared Hit Blocks", 0)) + int(
        plan.get("Shared Read Blocks", 0)
    )


async def _explained(db, query: str, args: tuple) -> dict:
    rows = await db.fetch_all("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query, *args)
    raw = rows[0]["QUERY PLAN"]
    return (json.loads(raw) if isinstance(raw, str) else raw)[0]


async def _explained_generic(db, query: str, args: tuple) -> dict:
    """The same query under the generic plan a prepared statement settles on."""
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        connection = tx.connection
        statement = await connection.prepare(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + db.prepare_query(query)
        )
        raw = (await statement.fetch(*args))[0]["QUERY PLAN"]
    return (json.loads(raw) if isinstance(raw, str) else raw)[0]


async def _pending_work(db, *, sessions: int, messages: int, generic: bool) -> int:
    pending_ids = await seed_history(
        db, sessions=sessions, messages=messages, pending=PENDING
    )
    query, args = await _pending_query(READER)
    plan = await (_explained_generic if generic else _explained)(db, query, args)
    rows = await get_pending_conversations(_Database(db), participant_did=READER)
    assert sorted(row["session_id"] for row in rows) == sorted(
        str(sid) for sid in pending_ids
    )
    assert all(row["unread_count"] == 1 for row in rows)
    return _buffers(plan["Plan"])


@pytest.mark.asyncio
@pytest.mark.parametrize("generic", [False, True], ids=["custom plan", "generic plan"])
@pytest.mark.parametrize(
    "grown",
    [
        pytest.param((TAIL_SESSIONS * 10, TAIL_MESSAGES), id="ten times the sessions"),
        pytest.param((TAIL_SESSIONS, TAIL_MESSAGES * 10), id="ten times the messages"),
    ],
)
async def test_pending_work_does_not_grow_with_read_history(
    aweb_cloud_db, generic, grown
):
    db = aweb_cloud_db.aweb_db
    base = await _pending_work(
        db, sessions=TAIL_SESSIONS, messages=TAIL_MESSAGES, generic=generic
    )
    await db.execute("TRUNCATE {{tables.chat_sessions}} CASCADE")
    sessions, messages = grown
    work = await _pending_work(
        db, sessions=sessions, messages=messages, generic=generic
    )

    assert work <= base * GROWTH_ALLOWANCE, (base, work)
