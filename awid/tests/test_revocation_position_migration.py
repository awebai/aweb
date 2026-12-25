"""Migrations 006 to 008: a list with revocations from before positions."""

import shutil
from uuid import uuid4

import pytest
from awid_service.testing import running_registry
from awid_service.testing_templates import AWID_MIGRATION_DIRECTORY
from nacl.signing import SigningKey
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager, DatabaseConfig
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
