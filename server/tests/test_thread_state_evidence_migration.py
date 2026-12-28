"""The backfill of thread state evidence for the threads stored before it."""

import pytest

from aweb.migrations import apply_native_migrations, pending_native_migrations
from aweb.migrations import mail_thread_state_evidence as backfill
from test_thread_state_evidence import CASES, _Thread, _write


@pytest.mark.asyncio
async def test_backfill_resumes_and_matches_the_writer(aweb_cloud_db, monkeypatch):
    db = aweb_cloud_db.aweb_db
    threads = []
    for mails in (CASES["answered by choice"], CASES["resolved with no question"]):
        thread = await _Thread(aweb_cloud_db).open()
        await _write(thread, mails[0])
        threads.append((thread, mails[1]))
    pointers = """SELECT conversation_id, state_question_message_id,
                         state_answer_message_id, state_resolve_message_id, state_opaque
                  FROM {{tables.conversations}} ORDER BY conversation_id"""
    written = await db.fetch_all(pointers)
    # unreachable-state: threads stored before migration 023, which carry no pointers.
    await db.execute(
        """UPDATE {{tables.conversations}}
           SET state_question_message_id = NULL, state_answer_message_id = NULL,
               state_resolve_message_id = NULL"""
    )
    # unreachable-state: the backfill as migration 035 leaves it, before its first run.
    await db.execute(
        """UPDATE {{tables.mail_thread_backfill}}
           SET done = false, conversation_after = NULL"""
    )
    pending = await pending_native_migrations(db)
    assert pending.pending_thread_evidence and not pending.ready
    assert "thread state evidence" in pending.message

    # Stop after the first batch of one thread: the next run goes on from it.
    monkeypatch.setattr(backfill, "BATCH_SIZE", 1)
    rebuild, calls = backfill.rebuild_thread_evidence, []

    async def interrupted(tx, conversation_id):
        if calls:
            raise RuntimeError("stopped")
        calls.append(conversation_id)
        await rebuild(tx, conversation_id)

    with monkeypatch.context() as stop:
        stop.setattr(backfill, "rebuild_thread_evidence", interrupted)
        with pytest.raises(RuntimeError, match="stopped"):
            await backfill.backfill_thread_evidence(db)
    progress = await db.fetch_one(
        "SELECT conversation_after, done FROM {{tables.mail_thread_backfill}}"
    )
    assert (progress["conversation_after"], progress["done"]) == (calls[0], False)

    await apply_native_migrations(db)
    assert (await pending_native_migrations(db)).ready
    assert await db.fetch_all(pointers) == written
    for thread, expected in threads:
        assert await thread.evidence() == expected


@pytest.mark.asyncio
async def test_the_stored_threads_are_read_again(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    several = {
        "act": "ask",
        "questions": [{"choices": ["Red", "Blue"], "text": "Which one?"}] * 2,
        "v": 3,
    }
    thread = await _Thread(aweb_cloud_db).open()
    await _write(thread, [("ask", "A", several)])
    newest = (
        "SELECT * FROM {{tables.conversation_newest_mail}} ORDER BY fact, sender_did"
    )
    written = await db.fetch_all(newest)
    assert {row["fact"] for row in written} == {"message", "turn_end"}
    # unreachable-state: a database of the version before 033, which took this ask for words.
    await db.execute(
        "UPDATE {{tables.conversations}} SET state_question_message_id = NULL"
    )
    await db.execute(
        "DELETE FROM {{tables.schema_migrations}} WHERE filename ~ '^03[345]_'"
    )
    assert await thread.evidence() == []
    await db.execute("DROP TABLE {{tables.conversation_newest_mail}}")
    await db.execute("DROP TABLE {{tables.mail_thread_backfill}}")
    await db.execute("DROP FUNCTION {{tables.count_unfolded_mail}} CASCADE")
    await db.execute("ALTER TABLE {{tables.conversations}} DROP COLUMN unfolded_mail")

    await apply_native_migrations(db)
    assert (await pending_native_migrations(db)).ready
    assert await thread.evidence() == ["ask"]
    assert await db.fetch_all(newest) == written
    # An older server that starts now has no threads to read in its own way.
    assert await db.fetch_value(
        "SELECT done FROM {{tables.mail_thread_state_backfill}}"
    )
