"""Upgrade an actual RC hooks-kit ledger after its retired source file is gone.

The server applies the installed aweb-naapp's `aweb_naapp_hooks` migrations to
its own schema. The archived SQL is test input from the released candidate, not
a migration source. In particular, no INSERT fabricates an applied
schema_migrations row.
"""

from importlib.resources import files
from pathlib import Path
from shutil import copyfile

import pytest
from pgdbm.migrations import AsyncMigrationManager

SOURCE = Path(str(files("aweb_naapp.hooks") / "migrations"))
ARCHIVE = Path(__file__).parent / "fixtures" / "retired_lock_migrations" / "hooks"
MODULE_NAME = "aweb_naapp_hooks"
# The last migration the released candidate applied.
CEILING = 2


def stage(destination: Path, *, old: bool) -> Path:
    destination.mkdir()
    retired = {p.name for p in ARCHIVE.glob("*.sql")}
    for path in SOURCE.glob("*.sql"):
        if path.name in retired:
            continue
        if not old or int(path.name.split("_", 1)[0]) <= CEILING:
            copyfile(path, destination / path.name)
    if old:
        for path in ARCHIVE.glob("*.sql"):
            copyfile(path, destination / path.name)
    return destination


async def seed(db, *, retired: bool) -> None:
    await db.execute(
        "INSERT INTO {{tables.owner_act_nonces}} "
        "(scope,team_id,nonce,act_sha256,expires_at) "
        "VALUES('app','ordinary:example.test','used-once','digest',NOW()+interval '1 hour')"
    )
    if retired:
        await db.execute(
            "INSERT INTO {{tables.protected_effect_receipts}} "
            "(operation_id,team_id,service_id,operation,variant,artifact_sha256,header_sha256) "
            "VALUES('00000000-0000-4000-8000-000000000001','ordinary:example.test',"
            "'old-service','old-effect','default',$1,$1)",
            "a" * 64,
        )


async def assert_cleanup_and_preserved_authority(db) -> None:
    assert not await db.fetch_value(
        "SELECT to_regclass('protected_effect_receipts') IS NOT NULL"
    )
    assert (
        await db.fetch_value(
            "SELECT nonce FROM {{tables.owner_act_nonces}} WHERE scope='app'"
        )
        == "used-once"
    )


@pytest.mark.asyncio
async def test_old_applied_files_can_be_absent_while_cleanup_preserves_live_data(
    test_db_factory, tmp_path
):
    db = await test_db_factory.create_db(suffix="retired_hooks", schema="hooks")
    old = stage(tmp_path / "rc", old=True)
    old_runner = AsyncMigrationManager(
        db, migrations_path=str(old), module_name=MODULE_NAME
    )
    await old_runner.apply_pending_migrations()
    original = await old_runner.get_applied_migrations()
    retired = {p.name for p in ARCHIVE.glob("*.sql")}
    assert retired <= original.keys()
    await seed(db, retired=True)

    current = stage(tmp_path / "current", old=False)
    assert not retired.intersection(p.name for p in current.glob("*.sql"))
    runner = AsyncMigrationManager(
        db, migrations_path=str(current), module_name=MODULE_NAME
    )
    # Real pgdbm must accept missing applied files, not treat them as modified.
    await runner.apply_pending_migrations()
    await assert_cleanup_and_preserved_authority(db)
    applied = await runner.get_applied_migrations()
    for name in retired:
        assert applied[name].checksum == original[name].checksum
    assert (await runner.apply_pending_migrations())["status"] == "up_to_date"


@pytest.mark.asyncio
async def test_cleanup_is_also_safe_for_a_fresh_database(test_db_factory, tmp_path):
    db = await test_db_factory.create_db(suffix="fresh_hooks", schema="hooks")
    current = stage(tmp_path / "current", old=False)
    runner = AsyncMigrationManager(
        db, migrations_path=str(current), module_name=MODULE_NAME
    )
    await runner.apply_pending_migrations()
    await seed(db, retired=False)
    await assert_cleanup_and_preserved_authority(db)
    assert (await runner.apply_pending_migrations())["status"] == "up_to_date"
