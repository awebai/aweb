from __future__ import annotations

from uuid import uuid4

import pytest
from pgdbm.errors import QueryError


@pytest.mark.asyncio
async def test_message_ingress_receipt_is_receiver_wide_and_transactional(
    aweb_cloud_db,
) -> None:
    db = aweb_cloud_db.aweb_db
    message_id = uuid4()
    session_id = uuid4()
    await db.execute(
        """
        INSERT INTO {{tables.messages}} (message_id, from_did, to_did, body)
        VALUES ($1, 'did:key:sender', 'did:key:recipient', 'mail')
        """,
        message_id,
    )
    await db.execute(
        "INSERT INTO {{tables.chat_sessions}} (session_id, created_by) VALUES ($1, 'did:key:sender')",
        session_id,
    )

    with pytest.raises(QueryError, match="message_id already belongs to mail storage"):
        await db.execute(
            """
            INSERT INTO {{tables.chat_messages}} (
                message_id, session_id, from_did, from_alias, body
            ) VALUES ($1, $2, 'did:key:sender', 'sender', 'chat')
            """,
            message_id,
            session_id,
        )

    receipt = await db.fetch_one(
        """
        SELECT message_id, storage_kind, legacy_unreplayable
        FROM {{tables.message_ingress_receipts}}
        WHERE message_id = $1
        """,
        message_id,
    )
    assert dict(receipt) == {
        "message_id": message_id,
        "storage_kind": "mail",
        "legacy_unreplayable": True,
    }

    await db.execute(
        "DELETE FROM {{tables.messages}} WHERE message_id = $1", message_id
    )
    assert (
        await db.fetch_value(
            "SELECT COUNT(*) FROM {{tables.message_ingress_receipts}} WHERE message_id = $1",
            message_id,
        )
        == 1
    )
    with pytest.raises(QueryError, match="message_id already claimed by mail storage"):
        await db.execute(
            """
            INSERT INTO {{tables.messages}} (message_id, from_did, to_did, body)
            VALUES ($1, 'did:key:other', 'did:key:recipient', 'replacement')
            """,
            message_id,
        )


@pytest.mark.asyncio
async def test_message_and_receipt_roll_back_together(aweb_cloud_db) -> None:
    db = aweb_cloud_db.aweb_db
    message_id = uuid4()

    with pytest.raises(RuntimeError, match="forced rollback"):
        async with db.transaction() as tx:
            await tx.execute(
                """
                INSERT INTO {{tables.messages}} (message_id, from_did, to_did, body)
                VALUES ($1, 'did:key:sender', 'did:key:recipient', 'mail')
                """,
                message_id,
            )
            raise RuntimeError("forced rollback")

    assert (
        await db.fetch_value(
            "SELECT COUNT(*) FROM {{tables.message_ingress_receipts}} WHERE message_id = $1",
            message_id,
        )
        == 0
    )


@pytest.mark.asyncio
async def test_contact_identity_binding_is_nullable_but_required_for_authority(
    aweb_cloud_db,
) -> None:
    columns = await aweb_cloud_db.aweb_db.fetch_all(
        """
        SELECT column_name, is_nullable
        FROM information_schema.columns
        WHERE table_schema = 'aweb' AND table_name = 'contacts'
          AND column_name = 'contact_did_aw'
        """
    )
    assert [dict(row) for row in columns] == [
        {"column_name": "contact_did_aw", "is_nullable": "YES"}
    ]

    with pytest.raises(QueryError, match="contacts_identity_binding_shape_valid"):
        await aweb_cloud_db.aweb_db.execute(
            """
            INSERT INTO {{tables.contacts}} (
                owner_did, contact_address, contact_did_aw,
                binding_controller_did, binding_accepted_at, label
            ) VALUES (
                'did:aw:owner', 'alpha.example/alice', NULL,
                'did:key:z6Mkcontroller', clock_timestamp(), 'partial'
            )
            """
        )


@pytest.mark.asyncio
async def test_message_ingress_receipt_primary_key_is_only_message_id(
    aweb_cloud_db,
) -> None:
    rows = await aweb_cloud_db.aweb_db.fetch_all(
        """
        SELECT a.attname
        FROM pg_index i
        JOIN pg_class c ON c.oid = i.indrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey)
        WHERE n.nspname = 'aweb' AND c.relname = 'message_ingress_receipts'
          AND i.indisprimary
        ORDER BY array_position(i.indkey, a.attnum)
        """
    )
    assert [row["attname"] for row in rows] == ["message_id"]
