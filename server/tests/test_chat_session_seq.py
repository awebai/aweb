"""The per-session number of chat messages and read receipts.

A trigger takes each number from chat_sessions.last_seq under the session's row
lock, for every writer.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest


LOCK_WAIT_BOUND_SECONDS = 5


async def _session(db, *dids: str) -> UUID:
    session_id = uuid4()
    await db.execute(
        "INSERT INTO {{tables.chat_sessions}} (session_id, created_by) VALUES ($1, 'alice')",
        session_id,
    )
    for did in dids:
        await db.execute(
            "INSERT INTO {{tables.chat_participants}} (session_id, did, alias) VALUES ($1, $2, $2)",
            session_id,
            did,
        )
    return session_id


async def _insert_message(db, session_id: UUID, body: str = "hello", **columns) -> UUID:
    names = ["session_id", "from_did", "from_alias", "body", *columns]
    values = [session_id, "did:aw:alice", "alice", body, *columns.values()]
    placeholders = ", ".join(f"${n}" for n in range(1, len(values) + 1))
    return await db.fetch_value(
        f"INSERT INTO {{{{tables.chat_messages}}}} ({', '.join(names)}) VALUES ({placeholders}) RETURNING message_id",
        *values,
    )


async def _seq(db, message_id: UUID) -> int:
    return await db.fetch_value(
        "SELECT seq FROM {{tables.chat_messages}} WHERE message_id = $1", message_id
    )


async def _last_seq(db, session_id: UUID) -> int:
    return await db.fetch_value(
        "SELECT last_seq FROM {{tables.chat_sessions}} WHERE session_id = $1",
        session_id,
    )


@pytest.mark.asyncio
async def test_a_supplied_seq_is_replaced_by_the_sessions_next_number(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db)
    first = await _insert_message(db, session_id)
    supplied = await _insert_message(db, session_id, seq=1)
    far = await _insert_message(db, session_id, seq=4000)
    assert [await _seq(db, message_id) for message_id in (first, supplied, far)] == [
        1,
        2,
        3,
    ]
    assert await _last_seq(db, session_id) == 3


@pytest.mark.asyncio
async def test_concurrent_inserts_in_a_session_are_numbered_in_commit_order(
    aweb_cloud_db,
):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db)
    second_pid: asyncio.Future[int] = asyncio.get_running_loop().create_future()
    async with db.transaction() as first_writer:
        first = await _insert_message(first_writer, session_id, "first")
        first_pid = await first_writer.fetch_value("SELECT pg_backend_pid()")

        async def second_writer() -> UUID:
            async with db.transaction() as tx:
                # The wait below is bounded by this test, not by the pool's
                # lock_timeout: a stalled host must not cancel it.
                await tx.execute("SET LOCAL lock_timeout = 0")
                second_pid.set_result(await tx.fetch_value("SELECT pg_backend_pid()"))
                return await _insert_message(tx, session_id, "second")

        waiting = asyncio.create_task(second_writer())
        # The second writer waits for the session row the first one holds.
        async with asyncio.timeout(LOCK_WAIT_BOUND_SECONDS):
            pid = await second_pid
            while first_pid not in (
                await db.fetch_value("SELECT pg_blocking_pids($1)", pid) or []
            ):
                assert not waiting.done(), waiting
                await asyncio.sleep(0.01)
    async with asyncio.timeout(LOCK_WAIT_BOUND_SECONDS):
        second = await waiting
    assert [await _seq(db, first), await _seq(db, second)] == [1, 2]
    assert await _last_seq(db, session_id) == 2


@pytest.mark.asyncio
async def test_a_rolled_back_insert_returns_its_number(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db)
    with pytest.raises(RuntimeError, match="abandoned"):
        async with db.transaction() as tx:
            await _insert_message(tx, session_id)
            raise RuntimeError("abandoned")
    assert await _seq(db, await _insert_message(db, session_id)) == 1


@pytest.mark.asyncio
async def test_an_open_insert_in_one_session_does_not_block_another_session(
    aweb_cloud_db,
):
    db = aweb_cloud_db.aweb_db
    held_session, free_session = await _session(db), await _session(db)
    async with db.transaction() as tx:
        await _insert_message(tx, held_session)
        async with asyncio.timeout(LOCK_WAIT_BOUND_SECONDS):
            free = await _insert_message(db, free_session)
    assert await _seq(db, free) == 1


@pytest.mark.asyncio
async def test_a_message_for_a_missing_session_is_a_foreign_key_violation(
    aweb_cloud_db,
):
    import asyncpg

    db = aweb_cloud_db.aweb_db
    with pytest.raises(Exception) as refused:
        await _insert_message(db, uuid4())
    cause = refused.value.__cause__ or refused.value
    assert isinstance(cause, asyncpg.exceptions.ForeignKeyViolationError), cause


@pytest.mark.asyncio
async def test_a_read_receipt_takes_a_number_when_it_is_written_or_changes(
    aweb_cloud_db,
):
    db = aweb_cloud_db.aweb_db
    session_id = await _session(db, "did:aw:bob")
    first, second = (
        await _insert_message(db, session_id),
        await _insert_message(db, session_id),
    )
    read_at = datetime(2026, 7, 1, tzinfo=timezone.utc)

    async def receipt_seq() -> int:
        return await db.fetch_value(
            "SELECT seq FROM {{tables.chat_read_receipts}} WHERE session_id = $1 AND did = 'did:aw:bob'",
            session_id,
        )

    async def upsert(message_id: UUID, at: datetime) -> int:
        await db.execute(
            """
            INSERT INTO {{tables.chat_read_receipts}} (session_id, did, last_read_message_id, last_read_at)
            VALUES ($1, 'did:aw:bob', $2, $3)
            ON CONFLICT (session_id, did) DO UPDATE
            SET last_read_message_id = EXCLUDED.last_read_message_id, last_read_at = EXCLUDED.last_read_at
            """,
            session_id,
            message_id,
            at,
        )
        return await receipt_seq()

    inserted = await upsert(first, read_at)
    assert inserted == 3
    advanced = await upsert(second, read_at)
    assert advanced > inserted
    # last_read_at moving backwards is still a receipt to deliver.
    earlier = await upsert(second, read_at - timedelta(hours=1))
    assert earlier > advanced
    assert earlier == await _last_seq(db, session_id)

    await db.execute(
        "UPDATE {{tables.chat_read_receipts}} SET agent_id = NULL WHERE session_id = $1",
        session_id,
    )
    assert await receipt_seq() == earlier
    await db.execute(
        "UPDATE {{tables.chat_read_receipts}} SET seq = 1 WHERE session_id = $1",
        session_id,
    )
    assert await receipt_seq() == await _last_seq(db, session_id) > earlier


@pytest.mark.asyncio
async def test_a_session_numbers_its_messages_uniquely(aweb_cloud_db):
    assert (
        await aweb_cloud_db.aweb_db.fetch_value(
            """
            SELECT pg_get_constraintdef(oid) FROM pg_constraint
            WHERE conrelid = 'aweb.chat_messages'::regclass
              AND conname = 'chat_messages_session_seq_unique'
            """
        )
        == "UNIQUE (session_id, seq)"
    )
