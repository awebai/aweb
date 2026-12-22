import asyncio
from datetime import datetime, timezone

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key
import aweb.messaging.chat as chat_service
import aweb.messaging.chat_storage as chat_storage
from aweb.messaging.chat import (
    ensure_session,
    get_message_history,
    mark_messages_read,
    send_in_session,
)
from aweb.lifecycle import _cleanup_chat_participants
from aweb.messaging.chat_models import SendMessageRequest
from aweb.messaging.chat_send import _record_wait
from aweb.service_errors import ValidationError
from member_rows import member_name_prefix


class _DbShim:
    def __init__(self, aweb_db):
        self._db = aweb_db

    def get_manager(self, name="aweb"):
        return self._db


async def _setup_team_and_agents(aweb_db):
    await aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ('backend:read-race.example', 'read-race.example', 'backend', 'did:key:z6Mkteam')
        """
    )

    agents = []
    for alias in ("alice", "bob"):
        signing_key = SigningKey.generate()
        did_key = did_from_public_key(bytes(signing_key.verify_key))
        row = await aweb_db.fetch_one(
            """
            INSERT INTO {{tables.agents}} (team_id, did_key, did_aw, alias, identity_scope, inbound_mode, name_prefix)
            VALUES ('backend:read-race.example', $1, $2, $3, 'global', 'open', $4)
            RETURNING agent_id
            """,
            did_key,
            f"did:aw:{alias}",
            alias,
            member_name_prefix(alias),
        )
        agents.append(
            {
                "agent_id": row["agent_id"],
                "team_id": "backend:read-race.example",
                "alias": alias,
                "did_key": did_key,
                "did_aw": f"did:aw:{alias}",
            }
        )
    return agents


class _FrozenDateTime(datetime):
    instant = datetime(2026, 7, 26, 20, 0, tzinfo=timezone.utc)

    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return cls.instant.replace(tzinfo=None)
        return cls.instant.astimezone(tz)


@pytest.mark.asyncio
async def test_message_inserted_during_presented_snapshot_remains_unread(
    aweb_cloud_db, monkeypatch
):
    db = _DbShim(aweb_cloud_db.aweb_db)
    alice, bob = await _setup_team_and_agents(aweb_cloud_db.aweb_db)
    session_id = await ensure_session(
        db,
        team_id="backend:read-race.example",
        participant_rows=[alice, bob],
        created_by="alice",
    )
    monkeypatch.setattr(chat_service, "datetime", _FrozenDateTime)
    monkeypatch.setattr(chat_storage, "datetime", _FrozenDateTime)

    presented = await send_in_session(
        db,
        session_id=session_id,
        sender_did=alice["did_aw"],
        sender_agent_id=str(alice["agent_id"]),
        body="presented before provider run",
    )
    assert presented is not None

    async with aweb_cloud_db.aweb_db.transaction() as writer_tx:
        concurrent = await send_in_session(
            _DbShim(writer_tx),
            session_id=session_id,
            sender_did=alice["did_aw"],
            sender_agent_id=str(alice["agent_id"]),
            body="committed after recipient acknowledgement",
        )
        assert concurrent is not None
        assert (
            presented["created_at"]
            == concurrent["created_at"]
            == _FrozenDateTime.instant
        )

        snapshot = await get_message_history(
            db,
            session_id=session_id,
            participant_did=bob["did_aw"],
            unread_only=True,
        )
        presented_ids = [row["message_id"] for row in snapshot]
        assert presented_ids == [str(presented["message_id"])]
        assert str(concurrent["message_id"]) not in presented_ids

        invisible = await get_message_history(
            db,
            session_id=session_id,
            participant_did=bob["did_aw"],
            message_id=str(concurrent["message_id"]),
        )
        assert invisible == [], "uncommitted message entered the recipient snapshot"

        # The read receipt takes its number from the session the open writer
        # holds, so the acknowledgement completes once that writer commits.
        acknowledgement = asyncio.create_task(
            mark_messages_read(
                db,
                session_id=session_id,
                participant_did=bob["did_aw"],
                participant_agent_id=str(bob["agent_id"]),
                message_ids=presented_ids,
            )
        )
        done, _ = await asyncio.wait({acknowledgement}, timeout=0.5)
        assert not done

    await acknowledgement
    receipt = await aweb_cloud_db.aweb_db.fetch_one(
        """
        SELECT last_read_message_id
        FROM {{tables.chat_read_receipts}}
        WHERE session_id = $1 AND did = $2
        """,
        session_id,
        bob["did_aw"],
    )
    assert str(receipt["last_read_message_id"]) == presented_ids[-1]

    retrievable = await get_message_history(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        message_id=str(concurrent["message_id"]),
    )
    assert [row["message_id"] for row in retrievable] == [str(concurrent["message_id"])]

    unread = await get_message_history(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        unread_only=True,
    )
    assert [row["message_id"] for row in unread] == [str(concurrent["message_id"])]


@pytest.mark.asyncio
async def test_mark_read_records_only_the_presented_message_ids(aweb_cloud_db):
    db = _DbShim(aweb_cloud_db.aweb_db)
    alice, bob = await _setup_team_and_agents(aweb_cloud_db.aweb_db)
    session_id = await ensure_session(
        db,
        team_id="backend:read-race.example",
        participant_rows=[alice, bob],
        created_by="alice",
    )

    messages = []
    for body in ("first", "not presented", "third"):
        message = await send_in_session(
            db,
            session_id=session_id,
            sender_did=alice["did_aw"],
            sender_agent_id=str(alice["agent_id"]),
            body=body,
        )
        assert message is not None
        messages.append(message)

    presented_ids = [str(messages[0]["message_id"]), str(messages[2]["message_id"])]
    result = await mark_messages_read(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        participant_agent_id=str(bob["agent_id"]),
        message_ids=presented_ids,
    )
    assert result["messages_marked"] == 2

    unread = await get_message_history(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        unread_only=True,
    )
    assert [row["message_id"] for row in unread] == [str(messages[1]["message_id"])]

    rows = await aweb_cloud_db.aweb_db.fetch_all(
        """
        SELECT message_id::text AS message_id
        FROM {{tables.chat_message_reads}}
        WHERE session_id = $1 AND did = $2
        ORDER BY message_id
        """,
        session_id,
        bob["did_aw"],
    )
    assert sorted(row["message_id"] for row in rows) == sorted(presented_ids)

    retry = await mark_messages_read(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        participant_agent_id=str(bob["agent_id"]),
        message_ids=presented_ids,
    )
    assert retry["messages_marked"] == 0


@pytest.mark.asyncio
async def test_watermark_and_exact_ids_produce_equivalent_read_state(aweb_cloud_db):
    """Both read modes leave the same read state; only exact ids store marks.

    A read up to a message moves the reader's watermark and stores no mark
    per message (aweb-aegq.4.10); exact ids store exactly the presented
    marks (aweb-sot.md, POST /v1/chat/sessions/{id}/read).
    """
    db = _DbShim(aweb_cloud_db.aweb_db)
    alice, bob = await _setup_team_and_agents(aweb_cloud_db.aweb_db)

    async def session_of_three():
        session_id = await ensure_session(
            db,
            team_id="backend:read-race.example",
            participant_rows=[alice, bob],
            created_by="alice",
        )
        messages = []
        for body in ("first", "second", "third"):
            message = await send_in_session(
                db,
                session_id=session_id,
                sender_did=alice["did_aw"],
                sender_agent_id=str(alice["agent_id"]),
                body=body,
            )
            assert message is not None
            messages.append(str(message["message_id"]))
        return session_id, messages

    async def marks(session_id):
        rows = await aweb_cloud_db.aweb_db.fetch_all(
            """
            SELECT message_id::text AS message_id
            FROM {{tables.chat_message_reads}}
            WHERE session_id = $1 AND did = $2
            ORDER BY message_id
            """,
            session_id,
            bob["did_aw"],
        )
        return [row["message_id"] for row in rows]

    async def unread(session_id):
        return await get_message_history(
            db,
            session_id=session_id,
            participant_did=bob["did_aw"],
            unread_only=True,
        )

    # The same pair shares one session: read three by watermark, then three
    # more by exact ids.
    session_id, watermark_ids = await session_of_three()
    watermark_result = await chat_service.mark_messages_read_up_to(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        participant_agent_id=str(bob["agent_id"]),
        up_to_message_id=watermark_ids[-1],
    )
    assert await unread(session_id) == []
    assert await marks(session_id) == []

    again, exact_ids = await session_of_three()
    assert again == session_id
    assert len(await unread(session_id)) == 3
    exact_result = await mark_messages_read(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        participant_agent_id=str(bob["agent_id"]),
        message_ids=exact_ids,
    )

    assert watermark_result["messages_marked"] == exact_result["messages_marked"] == 3
    assert await unread(session_id) == []
    pending = await chat_service.get_pending_conversations(
        db, participant_did=bob["did_aw"]
    )
    assert pending == []
    assert await marks(session_id) == sorted(exact_ids)


@pytest.mark.asyncio
async def test_mark_read_batch_limit_accepts_1000_and_rejects_1001(aweb_cloud_db):
    db = _DbShim(aweb_cloud_db.aweb_db)
    alice, bob = await _setup_team_and_agents(aweb_cloud_db.aweb_db)
    session_id = await ensure_session(
        db,
        team_id="backend:read-race.example",
        participant_rows=[alice, bob],
        created_by="alice",
    )
    rows = await aweb_cloud_db.aweb_db.fetch_all(
        """
        INSERT INTO {{tables.chat_messages}}
            (session_id, from_did, from_alias, body)
        SELECT $1, $2, 'alice', 'batch boundary'
        FROM generate_series(1, 1000)
        RETURNING message_id
        """,
        session_id,
        alice["did_aw"],
    )
    message_ids = [str(row["message_id"]) for row in rows]
    assert len(message_ids) == 1000

    accepted = await mark_messages_read(
        db,
        session_id=session_id,
        participant_did=bob["did_aw"],
        participant_agent_id=str(bob["agent_id"]),
        message_ids=message_ids,
    )
    assert accepted["messages_marked"] == 1000

    with pytest.raises(ValidationError, match="message_ids cannot exceed 1000 items"):
        await mark_messages_read(
            db,
            session_id=session_id,
            participant_did=bob["did_aw"],
            participant_agent_id=str(bob["agent_id"]),
            message_ids=[*message_ids, message_ids[0]],
        )


async def _wait_until_blocked_on_a_lock(aweb_db, *, deadline_seconds: float = 10.0):
    """Return once another backend of this database waits for a row lock."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + deadline_seconds
    while True:
        waiting = await aweb_db.fetch_value(
            """
            SELECT count(*) FROM pg_stat_activity
            WHERE datname = current_database()
              AND wait_event_type = 'Lock'
              AND pid <> pg_backend_pid()
            """
        )
        if waiting:
            return
        assert loop.time() < deadline, "mark-read never waited for the session row"
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
@pytest.mark.parametrize("mark", ["up_to", "presented"])
async def test_mark_read_and_send_take_the_session_row_in_one_order(
    aweb_cloud_db, mark
):
    """A send takes the session row for its seq, then the participant-state
    rows; mark-read takes the same rows in the same order, so the two never
    deadlock (aweb-aegm.12)."""
    aweb_db = aweb_cloud_db.aweb_db
    db = _DbShim(aweb_db)
    alice, bob = await _setup_team_and_agents(aweb_db)
    session_id = await ensure_session(
        db,
        team_id="backend:read-race.example",
        participant_rows=[alice, bob],
        created_by="alice",
    )
    first = await send_in_session(
        db,
        session_id=session_id,
        sender_did=alice["did_aw"],
        sender_agent_id=str(alice["agent_id"]),
        body="read by bob",
    )
    assert first is not None

    if mark == "up_to":
        read = chat_service.mark_messages_read_up_to(
            db,
            session_id=session_id,
            participant_did=bob["did_aw"],
            participant_agent_id=str(bob["agent_id"]),
            up_to_message_id=str(first["message_id"]),
        )
    else:
        read = mark_messages_read(
            db,
            session_id=session_id,
            participant_did=bob["did_aw"],
            participant_agent_id=str(bob["agent_id"]),
            message_ids=[str(first["message_id"])],
        )

    async with aweb_db.transaction() as writer_tx:
        # Alice's send has taken the session row for its seq, as the seq
        # trigger does, when Bob's mark-read starts.
        await writer_tx.execute(
            "SELECT 1 FROM {{tables.chat_sessions}} WHERE session_id = $1 FOR NO KEY UPDATE",
            session_id,
        )
        reading = asyncio.create_task(read)
        await _wait_until_blocked_on_a_lock(aweb_db)
        # The send goes on to count the message unread for Bob.
        second = await send_in_session(
            _DbShim(writer_tx),
            session_id=session_id,
            sender_did=alice["did_aw"],
            sender_agent_id=str(alice["agent_id"]),
            body="sent while bob reads",
        )
        assert second is not None

    result = await reading
    assert result["messages_marked"] == 1
    state = await aweb_db.fetch_one(
        """
        SELECT unread_count FROM {{tables.chat_participant_state}}
        WHERE session_id = $1 AND did = $2
        """,
        session_id,
        bob["did_aw"],
    )
    assert state["unread_count"] == 1


@pytest.mark.asyncio
async def test_participant_cleanup_and_send_take_the_session_row_in_one_order(
    aweb_cloud_db,
):
    """Lifecycle cleanup removes a departing participant, whose trigger
    deletes their participant-state row, and clears the session wait they
    started. It takes the session row first, as a send does, so the two
    never deadlock (aweb-aegm.17)."""
    aweb_db = aweb_cloud_db.aweb_db
    db = _DbShim(aweb_db)
    alice, bob = await _setup_team_and_agents(aweb_db)
    session_id = await ensure_session(
        db,
        team_id="backend:read-race.example",
        participant_rows=[alice, bob],
        created_by="alice",
    )
    # Bob's last message started a wait, as a send with wait_seconds records it.
    await _record_wait(
        db,
        SendMessageRequest(body="wait for me", wait_seconds=60),
        session_id=session_id,
        message={"created_at": datetime.now(timezone.utc)},
        actor_agent_id=str(bob["agent_id"]),
    )

    async def cleanup():
        async with aweb_db.transaction() as tx:
            return await _cleanup_chat_participants(
                tx, [bob["agent_id"]], "backend:read-race.example"
            )

    async with aweb_db.transaction() as writer_tx:
        # Alice's send has taken the session row for its seq, as the seq
        # trigger does, when Bob's departure is cleaned up.
        await writer_tx.execute(
            "SELECT 1 FROM {{tables.chat_sessions}} WHERE session_id = $1 FOR NO KEY UPDATE",
            session_id,
        )
        cleaning = asyncio.create_task(cleanup())
        await _wait_until_blocked_on_a_lock(aweb_db)
        # The send goes on to update every participant's state, Bob's too.
        sent = await send_in_session(
            _DbShim(writer_tx),
            session_id=session_id,
            sender_did=alice["did_aw"],
            sender_agent_id=str(alice["agent_id"]),
            body="sent while bob leaves",
        )
        assert sent is not None

    participants, waits_cleared, _ = await cleaning
    assert participants == ((str(session_id), bob["did_aw"]),)
    assert waits_cleared == 1
    remaining = await aweb_db.fetch_all(
        "SELECT did FROM {{tables.chat_participant_state}} WHERE session_id = $1",
        session_id,
    )
    assert [row["did"] for row in remaining] == [alice["did_aw"]]
