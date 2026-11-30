from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import asyncpg
import pytest
from pgdbm.errors import QueryError

from awid.address_names import address_name_key


@pytest.mark.asyncio
async def test_dns_namespaces_scope_id_has_no_foreign_key(awid_db_infra):
    db = awid_db_infra.get_manager("aweb")
    row = await db.fetch_one(
        """
        SELECT COUNT(*)::int AS count
        FROM pg_constraint c
        JOIN pg_class t
          ON t.oid = c.conrelid
        JOIN pg_namespace n
          ON n.oid = t.relnamespace
        JOIN pg_attribute a
          ON a.attrelid = t.oid
         AND a.attnum = ANY(c.conkey)
        WHERE n.nspname = $1
          AND t.relname = 'dns_namespaces'
          AND a.attname = 'scope_id'
          AND c.contype = 'f'
        """,
        db.schema or "public",
    )

    assert row is not None
    assert row["count"] == 0


@pytest.mark.asyncio
async def test_route_level_delivery_origin_schema(awid_db_infra):
    db = awid_db_infra.get_manager("aweb")
    rows = await db.fetch_all(
        """
        SELECT 'dns_namespaces' AS table_name, attname AS column_name
        FROM pg_attribute
        WHERE attrelid = '{{tables.dns_namespaces}}'::regclass
          AND attname = 'default_delivery_origin'
          AND NOT attisdropped
        UNION ALL
        SELECT 'did_aw_mappings' AS table_name, attname AS column_name
        FROM pg_attribute
        WHERE attrelid = '{{tables.did_aw_mappings}}'::regclass
          AND attname = 'delivery_origin'
          AND NOT attisdropped
        ORDER BY table_name, column_name
        """
    )

    assert [(row["table_name"], row["column_name"]) for row in rows] == [
        ("dns_namespaces", "default_delivery_origin"),
    ]


@pytest.mark.asyncio
async def test_did_aw_mappings_has_no_address_fields(awid_db_infra):
    db = awid_db_infra.get_manager("aweb")
    rows = await db.fetch_all(
        """
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = $2
          AND table_name = 'did_aw_mappings'
          AND column_name = ANY($1::text[])
        """,
        ["server_url", "address", "handle"],
        db.schema or "public",
    )

    assert [row["column_name"] for row in rows] == []


@pytest.mark.asyncio
async def test_public_addresses_resolve_key_by_fk_only(awid_db_infra):
    db = awid_db_infra.get_manager("aweb")
    rows = await db.fetch_all(
        """
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = $2
          AND table_name = 'public_addresses'
          AND column_name = ANY($1::text[])
        ORDER BY column_name
        """,
        ["current_did_key", "reachability", "visible_to_team_id"],
        db.schema or "public",
    )
    assert [row["column_name"] for row in rows] == []

    now = datetime.now(timezone.utc)
    namespace_id = uuid4()
    await db.execute(
        """
        INSERT INTO {{tables.dns_namespaces}}
            (namespace_id, domain, verification_status, created_at)
        VALUES ($1, $2, 'verified', $3)
        """,
        namespace_id,
        "fk-address.example",
        now,
    )
    with pytest.raises(QueryError) as excinfo:
        await db.execute(
            """
            INSERT INTO {{tables.public_addresses}}
                (address_id, namespace_id, name, name_key, did_aw, created_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            """,
            uuid4(),
            namespace_id,
            "missing",
            address_name_key("missing"),
            "did:aw:missing",
            now,
        )
    assert isinstance(excinfo.value.__cause__, asyncpg.ForeignKeyViolationError)


@pytest.mark.asyncio
async def test_the_retired_team_lock_is_absent_and_custody_tables_remain(
    awid_db_infra,
):
    db = awid_db_infra.get_manager("aweb")
    schema = db.schema or "public"

    async def exists(table: str) -> bool:
        return await db.fetch_value(
            "SELECT to_regclass(format('%I.%I', $1::text, $2::text)) IS NOT NULL",
            schema,
            table,
        )

    assert not await exists("team_protection")
    assert not await exists("protected_effect_receipts")
    # The separate, released attestation feature is not the lock.
    for table in ("team_custodians", "member_custody", "member_person"):
        assert await exists(table), table
