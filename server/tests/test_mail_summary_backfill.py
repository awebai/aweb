"""Upgrade a real pre-summary schema and resume from a committed batch."""

from datetime import datetime, timezone
import shutil

import pytest
from pgdbm import AsyncMigrationManager

from aweb.db import DatabaseInfra
from aweb.identity_auth_deps import MessagingAuth
from aweb.messaging.conversations import create_conversation
from aweb.messaging.mail_ack import acknowledge_mail
from aweb.messaging.mail_attribution import exact_incoming_mail_sql
from aweb.messaging.mail_storage import (
    MailAttestation,
    MailRecipient,
    MailSender,
    MailStorageInput,
    PlaintextMailContent,
    store_mail,
)
from aweb.messaging.participant_succession import MailSuccessionScope
from aweb.messaging.thread_notices import UNREAD_MAIL_SQL
from aweb.migrations import (
    apply_native_migrations,
    mail_conversation_summary,
    native_migration_modules,
    pending_native_migrations,
)
from aweb.routes.events import _current_actionable_mail
from test_mcp_mail_conversation_parity import mail_server  # noqa: F401

__all__ = ["mail_server"]

VIEWER = "did:aw:viewer"
VIEWER_KEY = "did:key:viewer"
PEER = "did:aw:peer"


async def _send(infra, *, conversation_id=None, sender=PEER, target=VIEWER):
    return await store_mail(
        infra,
        message=MailStorageInput(
            sender=MailSender(did=sender),
            recipient=MailRecipient(did=target),
            content=PlaintextMailContent(subject="Subject", body="Body"),
            attestation=MailAttestation(),
            priority="normal",
            conversation_id=conversation_id,
        ),
    )


async def _raw_total(db, did):
    return await db.fetch_value(
        f"""SELECT COUNT(*) FROM {{{{tables.messages}}}} m
            WHERE {exact_incoming_mail_sql("$1")} AND {UNREAD_MAIL_SQL}""",
        [did],
    )


@pytest.mark.asyncio
async def test_mail_summary_backfill_resumes_and_keeps_committed_deltas(
    shared_test_pool, tmp_path, monkeypatch
):
    infra = DatabaseInfra()
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=False)
    try:
        db = infra.get_manager("aweb")
        modules = native_migration_modules()
        for path in modules[0].migrations_path.glob("00[1-7]_*.sql"):
            shutil.copyfile(path, tmp_path / path.name)
        await AsyncMigrationManager(
            db, migrations_path=str(tmp_path), module_name=modules[0].module_name
        ).apply_pending_migrations()

        conversation_ids = []
        for _ in range(4):
            conversation = await create_conversation(
                infra,
                conversation_type="mail",
                created_by_did=PEER,
                initiator={"did": PEER, "transport_hint": "local"},
                recipients=[
                    {
                        "did": VIEWER,
                        "transport_hint": "local",
                        "current_did_key": VIEWER_KEY,
                    }
                ],
            )
            cid = conversation["conversation_id"]
            conversation_ids.append(cid)
            await _send(infra, conversation_id=cid, target=VIEWER_KEY)
            await _send(infra, conversation_id=cid, sender=VIEWER_KEY, target=VIEWER)
        legacy = await _send(infra)
        await _send(infra, sender=VIEWER, target=VIEWER)

        for module in modules:
            await AsyncMigrationManager(
                db,
                migrations_path=str(module.migrations_path),
                module_name=module.module_name,
            ).apply_pending_migrations()
        state = await pending_native_migrations(db)
        assert state.pending_mail_summary and not state.ready

        # A new writer initializes one old thread and the legacy recipient
        # before the resumable backfill starts. Repeating the read changes the
        # count only once, including this old legacy message.
        await _send(infra, conversation_id=conversation_ids[0], target=VIEWER_KEY)
        await _send(infra)
        auth = MessagingAuth(
            did_aw=VIEWER,
            did_key=VIEWER_KEY,
            alias="viewer",
            address=None,
            team_id=None,
            agent_id=None,
        )
        for expected in ([legacy.message_id], []):
            assert (
                await acknowledge_mail(
                    infra,
                    auth,
                    [legacy.message_id],
                    read_at=datetime.now(timezone.utc),
                    agent_wake_publisher=None,
                    on_mutation=None,
                )
                == expected
            )

        monkeypatch.setattr(mail_conversation_summary, "BATCH_SIZE", 1)
        async with db.transaction() as tx:
            await mail_conversation_summary._backfill_conversations(tx, None)
        progress = await db.fetch_one(
            """SELECT phase, conversation_after FROM {{tables.mail_summary_backfill}}
               WHERE singleton"""
        )
        assert progress["phase"] == "conversations" and progress["conversation_after"]

        await apply_native_migrations(db)
        assert (await pending_native_migrations(db)).ready
        for did in (VIEWER, PEER, VIEWER_KEY):
            maintained = await db.fetch_value(
                "SELECT unread_count FROM {{tables.mail_unread_totals}} WHERE did = $1",
                did,
            )
            assert (maintained or 0) == await _raw_total(db, did)
        for cid in conversation_ids:
            summary = await db.fetch_one(
                """SELECT last_message_id, last_message_at, unread_count
                   FROM {{tables.conversation_participants}}
                   WHERE conversation_id = $1 AND did = $2""",
                cid,
                VIEWER,
            )
            latest = await db.fetch_one(
                """SELECT message_id, created_at FROM {{tables.messages}}
                   WHERE conversation_id = $1 ORDER BY created_at DESC, message_id DESC
                   LIMIT 1""",
                cid,
            )
            assert (summary["last_message_id"], summary["last_message_at"]) == (
                latest["message_id"],
                latest["created_at"],
            )
            assert summary["unread_count"] == (2 if cid == conversation_ids[0] else 1)
        await apply_native_migrations(db)
        assert await _raw_total(db, VIEWER) == 6
        assert (
            await db.fetch_value(
                "SELECT unread_count FROM {{tables.mail_unread_totals}} WHERE did = $1",
                VIEWER,
            )
            == 6
        )
    finally:
        await infra.close()


@pytest.mark.asyncio
async def test_snapshot_total_excludes_legacy_self_mail_across_viewer_spellings(
    mail_server,
):
    env = mail_server
    await _send(env.fixture.infra, sender=env.pilot_did, target=env.pilot_stable)
    incoming = await _send(
        env.fixture.infra, sender=env.human_stable, target=env.pilot_stable
    )
    snapshot = await _current_actionable_mail(
        env.db,
        inbox_dids=[env.pilot_stable, env.pilot_did],
        mail_scope=MailSuccessionScope(),
    )
    assert [row["message_id"] for row in snapshot] == [str(incoming.message_id)]
    assert snapshot[0]["unread_count"] == 1
