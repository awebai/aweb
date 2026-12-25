"""Migrations 006 to 009: lists from before positions, and from before marks."""

import asyncio
import shutil
from uuid import uuid4

import pytest
from awid_service.testing import running_registry
from awid_service.testing_templates import AWID_MIGRATION_DIRECTORY
from nacl.signing import SigningKey
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager, DatabaseConfig
from rotation_race_harness import blocked_backend
from test_revocation_position import _reader, _redis
from test_revocation_scan_late_commit import NAME, _did_key


@pytest.mark.asyncio
async def test_a_list_from_before_positions_goes_on_from_its_start(
    test_db_factory, monkeypatch, tmp_path
):
    domain = f"upgraded-{uuid4().hex}.example"
    for path in AWID_MIGRATION_DIRECTORY.glob("*.sql"):
        if path.name < "006_":
            shutil.copyfile(path, tmp_path / path.name)
    database = await test_db_factory.create_db(suffix="revocation_position_upgrade")
    url = database.config.get_dsn()
    pool = await AsyncDatabaseManager.create_shared_pool(
        DatabaseConfig(connection_string=url, min_connections=1, max_connections=2)
    )
    try:
        db = AsyncDatabaseManager(pool=pool, schema="awid")
        await db.execute('CREATE SCHEMA IF NOT EXISTS "awid"')
        await AsyncMigrationManager(
            db,
            migrations_path=str(tmp_path),
            module_name="awid-service",
            migrations_table="schema_migrations",
        ).apply_pending_migrations()
        # unreachable-state: a team of a registry from before positions.
        team = await db.fetch_value(
            "INSERT INTO {{tables.teams}} (domain, name, display_name, team_did_key)"
            " VALUES ($1, $2, $2, $3) RETURNING team_uuid",
            domain,
            NAME,
            _did_key(SigningKey.generate()),
        )
        # unreachable-state: its revocations, from before positions.
        await db.execute(
            "INSERT INTO {{tables.team_certificates}}"
            " (team_uuid, certificate_id, member_did_key, alias, revoked_at)"
            " SELECT $1, 'old-' || n, $2 || n, 'old-' || n, now()"
            " FROM generate_series(1, 2) n",
            team,
            "did:key:zOld",
        )
    finally:
        await pool.close()

    async with (
        _redis() as redis,
        running_registry(url, redis=redis) as registry,
        _reader(registry, redis, monkeypatch, domain) as reader,
    ):
        revoked, _ = await reader.read()
        assert revoked == {"old-1", "old-2"}
        assert await reader.read() == ({"old-1", "old-2"}, [[]])


@pytest.mark.asyncio
async def test_writers_in_progress_leave_no_position_without_a_mark(
    test_db_factory, monkeypatch, tmp_path
):
    """One writer has its position when migration 009 starts, and one waits
    behind the migration, inside the function that takes the position."""
    domain = f"marked-{uuid4().hex}.example"
    for path in AWID_MIGRATION_DIRECTORY.glob("*.sql"):
        if path.name < "009_":
            shutil.copyfile(path, tmp_path / path.name)
    database = await test_db_factory.create_db(suffix="revocation_position_marked")
    url = database.config.get_dsn()
    pool = await AsyncDatabaseManager.create_shared_pool(
        DatabaseConfig(connection_string=url, min_connections=1, max_connections=6)
    )

    async def take(tx):
        await tx.fetch_value(
            "SELECT {{tables.take_team_revocation_position}}($1, $2)", domain, NAME
        )

    async def write(db):
        async with db.transaction() as tx:
            await take(tx)

    try:
        db = AsyncDatabaseManager(pool=pool, schema="awid")
        await db.execute('CREATE SCHEMA IF NOT EXISTS "awid"')

        def migrations(directory):
            return AsyncMigrationManager(
                db,
                migrations_path=str(directory),
                module_name="awid-service",
                migrations_table="schema_migrations",
            )

        await migrations(tmp_path).apply_pending_migrations()
        async with asyncio.TaskGroup() as tasks:
            async with db.transaction() as first:
                await take(first)
                writer = await first.fetch_value("SELECT pg_backend_pid()")
                migration = tasks.create_task(
                    migrations(AWID_MIGRATION_DIRECTORY).apply_pending_migrations()
                )
                migrating = await blocked_backend(
                    db, blocked_by=writer, request=migration
                )
                second = tasks.create_task(write(db))
                await blocked_backend(db, blocked_by=migrating, request=second)
        rows = await db.fetch_all(
            "SELECT l.position, p.position AS marked"
            " FROM {{tables.team_revocation_positions}} p"
            " JOIN {{tables.team_revocation_lists}} l ON l.list_id = p.list_id"
            " ORDER BY p.position"
        )
        assert [(r["position"], r["marked"]) for r in rows] == [(2, 1), (2, 2)]
    finally:
        await pool.close()
