"""Migration 027: a session grant names the certificate that issued it."""

import shutil
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from did_key_fixtures import named_did_key
from pgdbm import AsyncMigrationManager
from pgdbm.errors import QueryError

from aweb.db import DatabaseInfra
from aweb.migrations import apply_native_migrations, native_migration_modules

TEAM = "backend:grant-issuer.example"


async def _grant(db, subject, issuer):
    grant, now = uuid4(), datetime.now(timezone.utc)
    # unreachable-state: a grant row as a server before 027 could store it.
    await db.execute(
        "INSERT INTO {{tables.identity_session_grants}} (grant_id, team_id, "
        "subject_agent_id, grant_did_key, scopes, issued_by_certificate_id, "
        "issued_at, expires_at) VALUES ($1, $2, $3, $4, ARRAY['mail.read'], $5, $6, $7)",
        grant,
        TEAM,
        subject,
        named_did_key(f"grant-{grant}"),
        issuer,
        now,
        now + timedelta(hours=1),
    )
    return grant


@pytest.mark.asyncio
async def test_027_ends_grants_with_no_issuer_and_refuses_new_ones(
    shared_test_pool, tmp_path
):
    infra = DatabaseInfra()
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=False)
    try:
        db = infra.get_manager("aweb")
        native, hooks = native_migration_modules()
        for path in sorted(native.migrations_path.glob("*.sql")):
            if path.name < "027_":
                shutil.copyfile(path, tmp_path / path.name)
        for path, module in (
            (tmp_path, native.module_name),
            (hooks.migrations_path, hooks.module_name),
        ):
            await AsyncMigrationManager(
                db, migrations_path=str(path), module_name=module
            ).apply_pending_migrations()
        # unreachable-state: the team of a database from before it, which no route serves.
        await db.execute(
            "INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key) "
            "VALUES ($1, 'grant-issuer.example', 'backend', $2)",
            TEAM,
            named_did_key("team"),
        )
        # unreachable-state: the grants' subject in a database from before it.
        subject = await db.fetch_value(
            "INSERT INTO {{tables.agents}} (team_id, did_key, alias, identity_scope, "
            "inbound_mode, name_prefix) VALUES ($1, $2, 'alice', 'local', 'open', 'alice') "
            "RETURNING agent_id",
            TEAM,
            named_did_key("alice"),
        )
        kept = await _grant(db, subject, "certificate-1")
        for issuer in (None, "", "  "):
            await _grant(db, subject, issuer)

        await apply_native_migrations(db)

        rows = await db.fetch_all(
            "SELECT grant_id FROM {{tables.identity_session_grants}}"
        )
        assert [row["grant_id"] for row in rows] == [kept]
        with pytest.raises(QueryError, match="not-null constraint"):
            await _grant(db, subject, None)
        with pytest.raises(QueryError, match="identity_session_grants_issuer_check"):
            await _grant(db, subject, "  ")
        await _grant(db, subject, "certificate-2")
    finally:
        await infra.close()
