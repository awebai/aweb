"""The migration that allows one active version of each team document.

Upgrades still run 050 on team_instructions and team_roles before 065 and 066
drop them.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager

import aweb

MIGRATIONS = Path(aweb.__file__).parent / "migrations" / "aweb"
ONE_ACTIVE_MIGRATION = "050_one_active_team_document.sql"
UPGRADED_TABLES = pytest.mark.parametrize("table", ["team_instructions", "team_roles"])


async def _insert_active(db, table: str, team_id: str, version: int) -> None:
    await db.execute(
        f"INSERT INTO {{{{tables.{table}}}}} (team_id, version, is_active) VALUES ($1, $2, true)",
        team_id,
        version,
    )


@UPGRADED_TABLES
@pytest.mark.asyncio
async def test_migration_refuses_teams_with_two_active_versions_and_changes_nothing(
    shared_test_pool,
    tmp_path,
    table,
):
    await AsyncDatabaseManager(pool=shared_test_pool, schema=None).execute(
        "CREATE SCHEMA aweb"
    )
    db = AsyncDatabaseManager(pool=shared_test_pool, schema="aweb")
    staged = tmp_path / "migrations"
    staged.mkdir()
    for migration in sorted(MIGRATIONS.glob("*.sql")):
        if migration.name < ONE_ACTIVE_MIGRATION:
            shutil.copy(migration, staged / migration.name)
    manager = AsyncMigrationManager(
        db,
        migrations_path=str(staged),
        module_name="one-active-upgrade-test",
        migrations_table="schema_migrations",
    )
    await manager.apply_pending_migrations()

    for team_id in ("first:acme.com", "second:acme.com"):
        await _insert_active(db, table, team_id, 1)
        await _insert_active(db, table, team_id, 2)
    await _insert_active(db, table, "sound:acme.com", 1)

    shutil.copy(MIGRATIONS / ONE_ACTIVE_MIGRATION, staged / ONE_ACTIVE_MIGRATION)
    with pytest.raises(
        Exception, match=f"2 teams have more than one active row in {table}"
    ):
        await manager.apply_pending_migrations()

    active = await db.fetch_value(
        f"SELECT COUNT(*) FROM {{{{tables.{table}}}}} WHERE is_active"
    )
    assert active == 5

    await db.execute(
        f"UPDATE {{{{tables.{table}}}}} SET is_active = false WHERE version = 1 AND team_id <> 'sound:acme.com'"
    )
    await manager.apply_pending_migrations()
    with pytest.raises(Exception, match=f"{table}_one_active"):
        await _insert_active(db, table, "sound:acme.com", 2)
