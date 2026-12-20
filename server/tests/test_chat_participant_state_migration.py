"""Migration 017 backfills chat state for sessions that predate it (aweb-aegq.4.10).

Reason 3 (does not scale), Juan's yes of 20 December. A deployment upgrading
to 017 holds sessions with no participant state; readiness reports the
backfill as pending, and apply_native_migrations makes every participant's
row from the session's history: its unread count and its watermark over the
read prefix, by the rule pending used before.
"""

import shutil

import pytest
from pgdbm import AsyncMigrationManager

from aweb.db import DatabaseInfra
from aweb.messaging.chat import ensure_session
from aweb.messaging.chat_storage import store_chat
from aweb.migrations.mail_conversation_summary import backfill_mail_summary

TEAM = "backend:state-backfill.example"
PEOPLE = ("alice", "bob", "carol")


def _did(name):
    return f"did:aw:{name}"


@pytest.mark.asyncio
async def test_upgrade_to_017_backfills_every_participants_state(
    shared_test_pool, tmp_path
):
    from aweb.migrations import (
        NativeMigration,
        apply_native_migrations,
        native_migration_modules,
        pending_native_migrations,
    )

    infra = DatabaseInfra()
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=False)
    try:
        db = infra.get_manager("aweb")
        legacy, hooks = native_migration_modules()
        # Every migration below this one, as a deployment upgrading to it holds.
        for path in sorted(legacy.migrations_path.glob("*.sql")):
            if path.name < "017_":
                shutil.copyfile(path, tmp_path / path.name)
        await AsyncMigrationManager(
            db, migrations_path=str(tmp_path), module_name=legacy.module_name
        ).apply_pending_migrations()
        await AsyncMigrationManager(
            db,
            migrations_path=str(hooks.migrations_path),
            module_name=hooks.module_name,
        ).apply_pending_migrations()

        # unreachable-state: a team row written directly, standing in for the deployment's team before 017.
        await db.execute(
            "INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key) "
            "VALUES ($1, 'state-backfill.example', 'backend', 'did:key:z6MkTeam')",
            TEAM,
        )
        rows = [{"did": _did(name), "alias": name, "agent_id": None} for name in PEOPLE]
        talk = await ensure_session(
            infra, team_id=TEAM, participant_rows=rows, created_by=_did("alice")
        )
        quiet = await ensure_session(
            infra, team_id=TEAM, participant_rows=rows[:2], created_by=_did("alice")
        )
        sent = []
        for sender in ("alice", "bob", "alice", "alice", "carol"):
            stored = await store_chat(
                infra, session_id=talk, sender_did=_did(sender), body=sender
            )
            sent.append((sender, stored["message_id"], stored["seq"]))
        first, _, third, fourth, _ = sent
        for message in (first, third):
            # unreachable-state: exact-id read marks stored before 017, when the product read path did not yet know the state table.
            await db.execute(
                "INSERT INTO {{tables.chat_message_reads}} (session_id, did, message_id) "
                "VALUES ($1, $2, $3)",
                talk,
                _did("bob"),
                message[1],
            )

        state_migration = NativeMigration(
            legacy.module_name, "017_chat_participant_state.sql"
        )
        assert state_migration in (await pending_native_migrations(db)).pending
        # The schema step alone leaves the old sessions to the backfill.
        await AsyncMigrationManager(
            db,
            migrations_path=str(legacy.migrations_path),
            module_name=legacy.module_name,
        ).apply_pending_migrations()
        # Settle 009's mail-summary backfill, so that the chat backfill alone
        # holds readiness back.
        await backfill_mail_summary(db)
        readiness = await pending_native_migrations(db)
        assert readiness.pending == ()
        assert not readiness.pending_thread_state_notices
        assert not readiness.pending_mail_summary
        assert readiness.pending_chat_state and not readiness.ready
        assert (
            await db.fetch_value(
                "SELECT count(*) FROM {{tables.chat_participant_state}}"
            )
            == 0
        )

        await apply_native_migrations(db)
        assert (await pending_native_migrations(db)).ready

        state = {
            (row["session_id"], row["did"]): (
                row["unread_count"],
                row["read_through_seq"],
                row["last_message_seq"],
            )
            for row in await db.fetch_all(
                "SELECT session_id, did, unread_count, read_through_seq, last_message_seq "
                "FROM {{tables.chat_participant_state}}"
            )
        }
        last_seq = sent[-1][2]
        assert state == {
            # Bob read the first and third; the fourth (alice) and fifth
            # (carol) are unread, so his watermark stops below the fourth.
            (talk, _did("bob")): (2, fourth[2] - 1, last_seq),
            # Carol read nothing: alice's three and bob's one.
            (talk, _did("carol")): (4, first[2] - 1, last_seq),
            # Alice read nothing: bob's and carol's.
            (talk, _did("alice")): (2, sent[1][2] - 1, last_seq),
            (quiet, _did("alice")): (0, 0, None),
            (quiet, _did("bob")): (0, 0, None),
        }

        # After the backfill the triggers keep the rows: alice writes again.
        await store_chat(infra, session_id=talk, sender_did=_did("alice"), body="more")
        assert (
            await db.fetch_value(
                "SELECT unread_count FROM {{tables.chat_participant_state}} "
                "WHERE session_id = $1 AND did = $2",
                talk,
                _did("bob"),
            )
            == 3
        )
    finally:
        await infra.close()
