"""Upgrade a real pre-summary schema and resume from a committed batch."""

from datetime import datetime, timezone
from random import Random
import shutil
from uuid import UUID

import pytest
from pgdbm import AsyncMigrationManager
from pgdbm.errors import QueryError

from aweb.db import DatabaseInfra
from aweb.identity_auth_deps import MessagingAuth
from aweb.messaging.conversations import create_conversation
from aweb.messaging.mail_ack import acknowledge_mail
from aweb.messaging.mail_attribution import mail_identity_sql, readable_mail_sql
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
from test_messages_http import _insert_agent, _insert_team, _signed_identity_headers
from test_participant_identity_migration import seed_historical_mail

__all__ = ["mail_server"]

VIEWER = "did:aw:viewer"
VIEWER_KEY = "did:key:viewer"
PEER = "did:aw:peer"


async def _send(
    infra, *, conversation_id=None, sender=PEER, target=VIEWER, target_key=None
):
    return await store_mail(
        infra,
        message=MailStorageInput(
            sender=MailSender(did=sender),
            recipient=MailRecipient(did=target, current_did_key=target_key),
            content=PlaintextMailContent(subject="Subject", body="Body"),
            attestation=MailAttestation(),
            priority="normal",
            conversation_id=conversation_id,
        ),
    )


async def _raw_total(db, did, conversation_id=None):
    return await db.fetch_value(
        f"""SELECT COUNT(*) FROM {{{{tables.messages}}}} m
            WHERE {readable_mail_sql("$1")}
              AND {mail_identity_sql("to_did", "$1")}
              AND NOT {mail_identity_sql("from_did", "$1")}
              AND {UNREAD_MAIL_SQL}
              AND ($2::uuid IS NULL OR m.conversation_id = $2)""",
        [did],
        conversation_id,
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
            await seed_historical_mail(
                db, conversation_id=cid, sender=PEER, recipient=VIEWER_KEY
            )
            await seed_historical_mail(
                db, conversation_id=cid, sender=VIEWER_KEY, recipient=VIEWER
            )
        legacy = await seed_historical_mail(db, sender=PEER, recipient=VIEWER)
        team_id = "mail-summary:example.test"
        await _insert_team(db, team_id)
        viewer_agent = UUID(
            await _insert_agent(
                db,
                team_id=team_id,
                alias="viewer",
                did_key=VIEWER_KEY,
                did_aw=VIEWER,
                address="example.test/viewer",
            )
        )
        old_self = await seed_historical_mail(
            db,
            sender=VIEWER_KEY,
            recipient=VIEWER,
            sender_agent=viewer_agent,
            recipient_agent=viewer_agent,
        )

        # PostgreSQL leaves a real INVALID index when a concurrent build
        # fails. Migration 010 must replace it rather than receipt it.
        index_name = f"{db.schema}.idx_messages_legacy_sender_page"
        with pytest.raises(QueryError, match="could not create unique index"):
            await db.execute(
                """CREATE UNIQUE INDEX CONCURRENTLY idx_messages_legacy_sender_page
                   ON {{tables.messages}} (to_did) WHERE conversation_id IS NULL"""
            )
        assert await db.fetch_value(
            "SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)",
            index_name,
        )

        for module in modules:
            await AsyncMigrationManager(
                db,
                migrations_path=str(module.migrations_path),
                module_name=module.module_name,
            ).apply_pending_migrations()
        assert await db.fetch_value(
            "SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)",
            index_name,
        )
        state = await pending_native_migrations(db)
        assert state.pending_mail_summary and not state.ready

        # A new writer initializes one old thread and the legacy recipient
        # before the resumable backfill starts. Repeating the read changes the
        # count only once, including this old legacy message. (The writer
        # stores every mail in a thread; the legacy rows are the seeded ones.)
        await _send(infra, conversation_id=conversation_ids[0], target=VIEWER_KEY)
        await _send(infra, conversation_id=conversation_ids[1])
        auth = MessagingAuth(
            did_aw=VIEWER,
            did_key=VIEWER_KEY,
            alias="viewer",
            address=None,
            team_id=None,
            agent_id=None,
        )
        for expected in ([legacy], []):
            assert (
                await acknowledge_mail(
                    infra,
                    auth,
                    [legacy],
                    read_at=datetime.now(timezone.utc),
                    agent_wake_publisher=None,
                    on_mutation=None,
                )
                == expected
            )

        monkeypatch.setattr(mail_conversation_summary, "BATCH_SIZE", 1)
        async with db.transaction() as tx:
            await mail_conversation_summary._classify_own_sends(tx, None)
        progress = await db.fetch_one(
            """SELECT phase, message_after FROM {{tables.mail_summary_backfill}}
               WHERE singleton"""
        )
        assert progress["phase"] == "own_sends" and progress["message_after"]

        await apply_native_migrations(db)
        assert (await pending_native_migrations(db)).ready
        assert (
            await db.fetch_value(
                "SELECT own_send FROM {{tables.messages}} WHERE message_id = $1",
                old_self,
            )
            is True
        )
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
            assert summary["unread_count"] == (2 if cid in conversation_ids[:2] else 1)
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
async def test_snapshot_total_excludes_self_mail_across_viewer_spellings(
    mail_server,
):
    # Every stored mail belongs to a thread; a mail to oneself is one too.
    env = mail_server

    async def thread(sender, target):
        conversation = await create_conversation(
            env.fixture.infra,
            conversation_type="mail",
            created_by_did=sender,
            initiator={"did": sender, "transport_hint": "local"},
            recipients=[{"did": target, "transport_hint": "local"}],
        )
        return conversation["conversation_id"]

    own_message = await _send(
        env.fixture.infra,
        conversation_id=await thread(env.pilot_stable, env.pilot_stable),
        sender=env.pilot_did,
        target=env.pilot_stable,
        target_key=env.pilot_did,
    )
    incoming = await _send(
        env.fixture.infra,
        conversation_id=await thread(env.human_stable, env.pilot_stable),
        sender=env.human_stable,
        target=env.pilot_stable,
    )
    snapshot = await _current_actionable_mail(
        env.db,
        inbox_dids=[env.pilot_stable, env.pilot_did],
        mail_scope=MailSuccessionScope(),
    )
    assert [row["message_id"] for row in snapshot] == [str(incoming.message_id)]
    assert snapshot[0]["unread_count"] == 1
    assert (
        await env.db.fetch_value(
            "SELECT own_send FROM {{tables.messages}} WHERE message_id = $1",
            own_message.message_id,
        )
        is True
    )
    response = await env.client.get(
        "/v1/messages/unread-count",
        headers=_signed_identity_headers(
            env.pilot_key, env.pilot_did, env.pilot_stable, b""
        ),
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"unread_count": 1}


@pytest.mark.asyncio
async def test_multi_peer_unread_counters_match_history_after_mixed_sends_and_reads(
    mail_server,
):
    env = mail_server
    infra = env.fixture.infra
    keys = {
        env.pilot_stable: env.pilot_did,
        env.human_stable: env.human_did,
        "did:aw:third": "did:key:third",
    }
    people = list(keys)
    initiator, *recipients = (
        {"did": did, "alias": did, "transport_hint": "local"} for did in people
    )
    conversation = await create_conversation(
        infra,
        conversation_type="mail",
        created_by_did=people[0],
        initiator=initiator,
        recipients=recipients,
    )
    cid = conversation["conversation_id"]
    random = Random(411)
    for _ in range(12):
        sender, recipient = random.choices(people, k=2)
        received = await _send(
            infra,
            conversation_id=cid,
            sender=sender,
            target=recipient,
            target_key=keys[recipient],
        )
        if random.randrange(2) == 0:
            auth = MessagingAuth(
                did_aw=recipient, did_key=keys[recipient], address=None
            )
            for _ in range(2):
                await acknowledge_mail(
                    infra,
                    auth,
                    [received.message_id],
                    read_at=datetime.now(timezone.utc),
                    agent_wake_publisher=None,
                    on_mutation=None,
                )
        for did in people:
            unread = await _raw_total(env.db, did, cid)
            assert (
                await env.db.fetch_value(
                    """SELECT unread_count FROM {{tables.conversation_participants}}
                   WHERE conversation_id = $1 AND did = $2""",
                    cid,
                    did,
                )
                == unread
            )
            assert (
                await env.db.fetch_value(
                    "SELECT unread_count FROM {{tables.mail_unread_totals}} WHERE did = $1",
                    did,
                )
                or 0
            ) == unread
