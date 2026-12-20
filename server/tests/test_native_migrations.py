"""A host applies and checks every native migration module through one owner."""

import shutil
from uuid import UUID

import asyncpg
import pytest
from pgdbm import AsyncMigrationManager
from pgdbm.errors import QueryError

from aweb.db import DatabaseInfra
from aweb.messaging.contacts import add_contact
from test_events_http import _http_events, _next_named, privacy_app
from test_thread_state_delivery import (
    _acknowledged_thread,
    _read_as_bob,
    _signed_followup,
)

__all__ = ["privacy_app"]


def test_complete_native_migration_inventory_is_packaged():
    from aweb.migrations import native_migration_modules

    inventory = native_migration_modules()
    assert [module.module_name for module in inventory] == [
        "aweb-aweb",
        "aweb_naapp_hooks",
    ]
    assert (inventory[0].migrations_path / "004_contact_domains.sql").is_file()
    for module in inventory:
        assert module.migrations_path.is_dir()
        assert list(module.migrations_path.glob("*.sql")), module.module_name


@pytest.mark.asyncio
async def test_core_only_host_is_not_ready_until_owner_act_module_is_applied(
    shared_test_pool,
):
    from aweb.migrations import (
        AppliedNativeMigrations,
        PendingNativeMigrations,
        apply_native_migrations,
        native_migration_modules,
        pending_native_migrations,
    )

    infra = DatabaseInfra()
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=False)
    try:
        db = infra.get_manager("aweb")
        inventory = native_migration_modules()
        assert [module.module_name for module in inventory] == [
            "aweb-aweb",
            "aweb_naapp_hooks",
        ]
        fresh = await pending_native_migrations(db)
        assert isinstance(fresh, PendingNativeMigrations)
        assert not fresh.ready
        assert {item.module_name for item in fresh.pending} == {
            "aweb-aweb",
            "aweb_naapp_hooks",
        }

        # This is the old embedding behavior: apply core's directory only.
        await AsyncMigrationManager(
            db,
            migrations_path=str(inventory[0].migrations_path),
            module_name=inventory[0].module_name,
        ).apply_pending_migrations()
        core_only = await pending_native_migrations(db)
        assert not core_only.ready
        assert {item.module_name for item in core_only.pending} == {"aweb_naapp_hooks"}
        assert core_only.message.endswith(
            "Run apply_native_migrations(db) before serving traffic."
        )
        assert (
            await db.fetch_value("SELECT to_regclass('aweb.owner_act_nonces')") is None
        )

        applied = await apply_native_migrations(db)
        assert isinstance(applied, AppliedNativeMigrations)
        assert {item.module_name for item in applied.applied} == {"aweb_naapp_hooks"}
        assert (
            await db.fetch_value("SELECT to_regclass('aweb.owner_act_nonces')")
            is not None
        )
        assert (await pending_native_migrations(db)).ready
        assert (await apply_native_migrations(db)).applied == ()
    finally:
        await infra.close()


@pytest.mark.asyncio
async def test_native_initialization_satisfies_same_readiness_inventory(
    shared_test_pool,
):
    from aweb.migrations import pending_native_migrations

    infra = DatabaseInfra()
    await infra.initialize(shared_pool=shared_test_pool)
    try:
        ready = await pending_native_migrations(infra.get_manager("aweb"))
        assert ready.ready
        assert ready.pending == ()
    finally:
        await infra.close()


@pytest.mark.asyncio
async def test_migrated_schema_holds_no_native_send_outbox(aweb_cloud_db):
    """Finding 1.14: nothing serves the native prepared-send outbox, so a
    migrated database holds none of its tables, and the module that wrote
    them is gone."""
    import importlib.util

    db = aweb_cloud_db.aweb_db
    remaining = await db.fetch_one(
        "SELECT to_regclass('{{tables.human_channel_mutations}}') AS mutations, "
        "to_regclass('{{tables.human_channel_ingress}}') AS ingress, "
        "to_regclass('{{tables.human_channel_sends}}') AS sends"
    )
    assert dict(remaining) == {"mutations": None, "ingress": None, "sends": None}
    assert importlib.util.find_spec("aweb.human_channels.native") is None


@pytest.mark.asyncio
async def test_native_send_tables_are_dropped_only_when_empty(
    shared_test_pool, tmp_path
):
    """Finding 1.14: migration 005 refuses to drop the native-send tables
    while any of them holds a row, keeping the rows and recording nothing,
    and drops them once they are empty."""
    from aweb.migrations import (
        NativeMigration,
        NativeMigrationError,
        apply_native_migrations,
        native_migration_modules,
        pending_native_migrations,
    )

    infra = DatabaseInfra()
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=False)
    try:
        db = infra.get_manager("aweb")
        legacy, hooks = native_migration_modules()
        for name in (
            "001_initial.sql",
            "002_team_admission_requests.sql",
            "003_thread_state_notices.sql",
            "004_contact_domains.sql",
        ):
            shutil.copyfile(legacy.migrations_path / name, tmp_path / name)
        await AsyncMigrationManager(
            db, migrations_path=str(tmp_path), module_name=legacy.module_name
        ).apply_pending_migrations()
        await AsyncMigrationManager(
            db,
            migrations_path=str(hooks.migrations_path),
            module_name=hooks.module_name,
        ).apply_pending_migrations()
        # unreachable-state: a row in the retired native-send outbox, whose only writer is deleted.
        await db.execute(
            "INSERT INTO {{tables.human_channel_sends}} "
            "(message_id, issuer, request_hash, accepted) "
            "VALUES ('00000000-0000-0000-0000-000000000005', 'issuer.test', 'h', '{}')"
        )
        drop = NativeMigration(legacy.module_name, "005_drop_native_send_tables.sql")

        with pytest.raises(NativeMigrationError) as refused:
            await apply_native_migrations(db)
        assert "human_channel_sends holds rows" in str(refused.value.__cause__)
        assert drop in (await pending_native_migrations(db)).pending
        assert (
            await db.fetch_value("SELECT COUNT(*) FROM {{tables.human_channel_sends}}")
            == 1
        )

        # unreachable-state: an operator emptying the retired outbox before migrating again.
        await db.execute("DELETE FROM {{tables.human_channel_sends}}")
        assert drop in (await apply_native_migrations(db)).applied
        assert (
            await db.fetch_value("SELECT to_regclass('{{tables.human_channel_sends}}')")
            is None
        )
    finally:
        await infra.close()


@pytest.mark.asyncio
async def test_changed_migration_receipt_fails_readiness_actionably(aweb_cloud_db):
    from aweb.migrations import NativeMigrationError, pending_native_migrations

    db = aweb_cloud_db.aweb_db
    # Model operator corruption of the receipt, without editing a frozen SQL file.
    await db.execute(
        "UPDATE {{tables.schema_migrations}} SET checksum='changed' "
        "WHERE module_name='aweb_naapp_hooks'",
    )
    with pytest.raises(NativeMigrationError) as refused:
        await pending_native_migrations(db)
    assert refused.value.module_name == "aweb_naapp_hooks"
    assert refused.value.operation == "check"
    assert str(refused.value).endswith(
        "Check the database connection and packaged migration files, then retry before serving traffic."
    )
    assert refused.value.__cause__ is not None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "effect_kind", ["workspace_task_unclaimed", "team_task_unclaimed"]
)
async def test_outbox_refuses_effect_kinds_replay_cannot_apply(
    aweb_cloud_db, effect_kind
):
    db = aweb_cloud_db.aweb_db
    with pytest.raises(QueryError) as refused:
        # unreachable-state: an outbox effect of a kind no producer emits
        await db.execute(
            """
            INSERT INTO {{tables.lifecycle_side_effect_outbox}} (
                operation_id, effect_order, team_id, effect_kind, payload_json
            )
            VALUES (gen_random_uuid(), 0, 'backend:acme.com', $1, '{}'::jsonb)
            """,
            effect_kind,
        )
    assert isinstance(refused.value.__cause__, asyncpg.CheckViolationError)


@pytest.mark.asyncio
async def test_upgrade_from_002_adds_empty_domain_contacts_and_keeps_exact_contacts(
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
        for name in ("001_initial.sql", "002_team_admission_requests.sql"):
            shutil.copyfile(legacy.migrations_path / name, tmp_path / name)
        await AsyncMigrationManager(
            db, migrations_path=str(tmp_path), module_name=legacy.module_name
        ).apply_pending_migrations()
        await AsyncMigrationManager(
            db,
            migrations_path=str(hooks.migrations_path),
            module_name=hooks.module_name,
        ).apply_pending_migrations()
        await add_contact(
            infra,
            owner_did="did:aw:fixture",
            contact_address="example.test/old",
            label="retained",
        )
        next_migration = NativeMigration(legacy.module_name, "004_contact_domains.sql")
        pending = await pending_native_migrations(db)
        assert not pending.ready and next_migration in pending.pending
        assert (
            await db.fetch_value("SELECT to_regclass('aweb.contact_domains')") is None
        )

        applied = await apply_native_migrations(db)
        assert next_migration in applied.applied
        assert (await pending_native_migrations(db)).ready
        assert (await apply_native_migrations(db)).applied == ()
        assert (
            await db.fetch_value("SELECT COUNT(*) FROM {{tables.contact_domains}}") == 0
        )
        assert (
            await db.fetch_value(
                "SELECT label FROM {{tables.contacts}} WHERE contact_address='example.test/old'"
            )
            == "retained"
        )
    finally:
        await infra.close()


@pytest.mark.asyncio
async def test_native_upgrade_verifies_retained_notice_before_suppressing_replay(
    privacy_app,
):
    from aweb.migrations import apply_native_migrations, pending_native_migrations

    env = privacy_app
    cid = await _acknowledged_thread(env)
    valid = _signed_followup(env, cid, act={"act": "resolve"})
    invalid = _signed_followup(env, cid, act={"act": "reopen"}, body="Reopened.")
    bob = env.actors["bob"]
    # Write rows in the pre-003 shape, including an unverifiable legacy
    # signature. NULL is what migration 003 leaves on every old row.
    for payload in (valid, invalid):
        # unreachable-state: pre-003 unread mail with NULL notice classification, including a retained mismatched signature.
        await env.db.execute(
            """
            INSERT INTO {{tables.messages}}
                (message_id, conversation_id, from_did, to_did, subject, body,
                 signature, signed_payload, thread_state_notice)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)
            """,
            UUID(payload["message_id"]),
            UUID(cid),
            payload["from_did"],
            bob.did,
            payload["subject"],
            payload["body"],
            valid["signature"],
            payload["signed_payload"],
        )
    readiness = await pending_native_migrations(env.db)
    assert readiness.pending == ()
    assert not readiness.ready
    assert readiness.pending_thread_state_notices
    await apply_native_migrations(env.db)
    assert (await pending_native_migrations(env.db)).ready
    await apply_native_migrations(env.db)
    async with _http_events(env) as (frames, _):
        event = await _next_named(frames, "actionable_mail")
        assert event["message_id"] == invalid["message_id"]
        assert event["unread_count"] == 1
    history = await _read_as_bob(env, f"/v1/messages/conversations/{cid}")
    assert {valid["message_id"], invalid["message_id"]} <= {
        m["message_id"] for m in history["messages"]
    }
