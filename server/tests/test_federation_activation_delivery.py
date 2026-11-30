from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from enum import Enum, auto
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from nacl.signing import SigningKey
from awid.did import did_from_public_key
from pgdbm.errors import ConnectionError as DatabaseConnectionError

from awid.federation_errors import FederationAuthorityError
from aweb.federation.authority_state import AuthoritySecurityToken
from aweb.federation.delivery import (
    deliver_federated_phase_b,
    replay_federation_mutation_outbox,
)
from aweb.inbound_modes import set_identity_inbound_mode
from aweb.federation.envelope import FederationEnvelope
from did_key_fixtures import named_did_key
from chat_pair_support import route_pair as route_pair
from messaging_actor_support import admit_messaging_actor, set_messaging_inbound_mode
from test_messages_http import _federated_mail_payload, _registered_routing_pair
from awid.identity_observation import IdentityKind
from member_rows import member_name_prefix

__all__ = ["route_pair"]


class _AdmissionKey(Enum):
    CURRENT = auto()
    SUPERSEDED = auto()


class _DB:
    def __init__(self, manager) -> None:
        self.manager = manager

    def get_manager(self, _name="aweb"):
        return self.manager


def _envelope(
    *, message_id: UUID | None = None, kind: str = "mail"
) -> FederationEnvelope:
    return FederationEnvelope(
        type=kind,
        sender_did_aw="did:aw:alice",
        sender_current_did_key=named_did_key("z6Mkalice"),
        sender_address="alpha.example/alice",
        sender_delivery_origin="https://aweb.alpha.example",
        target_address="beta.example/bob",
        target_did_aw="did:aw:bob",
        target_current_did_key=named_did_key("z6Mkbob"),
        target_delivery_origin="https://aweb.beta.example",
        body="hello",
        subject="subject" if kind == "mail" else None,
        priority="normal" if kind == "mail" else None,
        message_id=str(message_id or uuid4()),
        conversation_id=str(uuid4()),
        timestamp=datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        signed_payload='{"signed":true}',
    )


async def _seed_recipient_and_authority(
    db, envelope: FederationEnvelope
) -> tuple[dict, AuthoritySecurityToken]:
    await db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ('backend:beta.example', 'beta.example', 'Beta', 'did:key:z6MktTJnUsVhPhJQmJrZgKFWXv7g44zYDtMN8fRBdX3KY6Jp' /* z6Mkteam */)
        """
    )
    recipient = await db.fetch_one(
        """
        INSERT INTO {{tables.agents}} (
            team_id, did_key, did_aw, address, alias, inbound_mode, identity_scope
        , did_aw_verified_key, name_prefix) VALUES (
            'backend:beta.example', $1, $2, $3, 'bob', 'open', 'global'
        , CASE WHEN NULLIF($2, '') IS NOT NULL THEN $1 END, $4)
        RETURNING agent_id, team_id, did_key, did_aw, address, alias, inbound_mode
        """,
        envelope.target_current_did_key,
        envelope.target_did_aw,
        envelope.target_address,
        member_name_prefix("bob"),
    )
    return dict(recipient), await _seed_sender_authority(db, envelope)


async def _seed_sender_authority(
    db, envelope: FederationEnvelope
) -> AuthoritySecurityToken:
    await db.execute(
        """
        INSERT INTO {{tables.federation_did_checkpoints}} (
            did_aw, seq, entry_hash, state_hash, current_did_key, revision
        ) VALUES ($1, 1, $2, $3, $4, 1)
        """,
        envelope.sender_did_aw,
        "a" * 64,
        "b" * 64,
        envelope.sender_current_did_key,
    )
    await db.execute(
        """
        INSERT INTO {{tables.federation_address_authority_cohorts}} (
            canonical_address, authority_selection, authority_name, controller_did,
            authority_statement_version, authority_statement_digest, inherited,
            registry_explicit, registry_origin, bound_did_aw, bound_current_did_key,
            checkpoint_seq, checkpoint_entry_hash, checkpoint_revision,
            authoritative_delivery_origin, authoritative_read_completed_at,
            expires_at, generation, revision, publishing_fence
        ) VALUES (
            $1, 'dns', '_awid.alpha.example', 'did:key:z6MkfcXDiqh8kmr8FivsFV3jYSYz5x5Ka1vNTVGnMy9Jn42q' /* z6Mkcontroller */,
            'aweb.federation-authority.dns.v1', $2, FALSE, TRUE,
            'https://registry.alpha.example', $3, $4, 1, $5, 1, $6,
            clock_timestamp(), clock_timestamp() + INTERVAL '59 seconds', 1, 1, 1
        )
        """,
        envelope.sender_address,
        "sha256:" + "c" * 64,
        envelope.sender_did_aw,
        envelope.sender_current_did_key,
        "a" * 64,
        envelope.sender_delivery_origin,
    )
    return AuthoritySecurityToken(
        envelope.sender_address or "",
        envelope.sender_did_aw,
        1,
        1,
    )


async def _seed_stored_route(db, envelope: FederationEnvelope, recipient: dict) -> dict:
    conversation_id = UUID(str(envelope.conversation_id))
    await db.execute(
        """
        INSERT INTO {{tables.conversations}} (
            conversation_id, conversation_type, team_id, created_by_did
        ) VALUES ($1, $2, $3, $4)
        """,
        conversation_id,
        envelope.type,
        recipient["team_id"],
        envelope.sender_did_aw,
    )
    await db.execute(
        """
        INSERT INTO {{tables.conversation_participants}} (
            conversation_id, did, agent_id, alias, address, delivery_origin,
            current_did_key, transport_hint, role
        ) VALUES
            ($1, $2, NULL, 'alice', $3, $4, $5, $6, 'initiator'),
            ($1, $7, $8, 'bob', $9, NULL, $10, 'local', 'participant')
        """,
        conversation_id,
        envelope.sender_did_aw,
        envelope.sender_address,
        envelope.sender_delivery_origin,
        envelope.sender_current_did_key,
        "federation:" + str(envelope.sender_delivery_origin),
        envelope.target_did_aw,
        recipient["agent_id"],
        envelope.target_address,
        envelope.target_current_did_key,
    )
    if envelope.type == "chat":
        await db.execute(
            """
            INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
            VALUES ($1, $2, $3)
            """,
            conversation_id,
            recipient["team_id"],
            envelope.sender_did_aw,
        )
        await db.execute(
            """
            INSERT INTO {{tables.chat_participants}} (
                session_id, did, agent_id, alias, address, delivery_origin,
                current_did_key
            ) VALUES
                ($1, $2, NULL, 'alice', $3, $4, $5),
                ($1, $6, $7, 'bob', $8, NULL, $9)
            """,
            conversation_id,
            envelope.sender_did_aw,
            envelope.sender_address,
            envelope.sender_delivery_origin,
            envelope.sender_current_did_key,
            envelope.target_did_aw,
            recipient["agent_id"],
            envelope.target_address,
            envelope.target_current_did_key,
        )
    conversation = {
        envelope.sender_did_aw: {
            "did": envelope.sender_did_aw,
            "address": envelope.sender_address,
            "delivery_origin": envelope.sender_delivery_origin,
            "current_did_key": envelope.sender_current_did_key,
            "transport_hint": "federation:" + str(envelope.sender_delivery_origin),
        },
        envelope.target_did_aw: {
            "did": envelope.target_did_aw,
            "address": envelope.target_address,
            "delivery_origin": None,
            "current_did_key": envelope.target_current_did_key,
            "transport_hint": "local",
        },
    }
    chat = (
        {
            did: {
                key: value
                for key, value in participant.items()
                if key != "transport_hint"
            }
            for did, participant in conversation.items()
        }
        if envelope.type == "chat"
        else None
    )
    return {"conversation": conversation, "chat": chat}


@pytest.mark.asyncio
async def test_phase_b_commits_receipt_message_participants_and_outbox_together(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)

    result = await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )

    assert result["message_id"] == envelope.message_id
    assert result["conversation_id"] == envelope.conversation_id
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.messages}} WHERE message_id = $1",
            UUID(envelope.message_id),
        )
        == 1
    )
    receipt = await manager.fetch_one(
        """
        SELECT envelope_hash, legacy_unreplayable, established_result
        FROM {{tables.message_ingress_receipts}} WHERE message_id = $1
        """,
        UUID(envelope.message_id),
    )
    assert receipt["envelope_hash"].startswith("sha256:")
    assert receipt["legacy_unreplayable"] is False
    established = receipt["established_result"]
    if isinstance(established, str):
        established = json.loads(established)
    assert established["message_id"] == envelope.message_id
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.federation_mutation_outbox}} WHERE message_id = $1",
            UUID(envelope.message_id),
        )
        == 1
    )
    route_hints = await manager.fetch_all(
        """
        SELECT did, transport_hint
        FROM {{tables.conversation_participants}}
        WHERE conversation_id = $1
        ORDER BY did
        """,
        UUID(str(envelope.conversation_id)),
    )
    assert {row["did"]: row["transport_hint"] for row in route_hints} == {
        envelope.sender_did_aw: "federation:" + str(envelope.sender_delivery_origin),
        envelope.target_did_aw: "local",
    }
    contact = await manager.fetch_one(
        """
        SELECT owner_did, contact_address, contact_did_aw,
               binding_controller_did, binding_accepted_at, status
        FROM {{tables.contacts}}
        WHERE owner_did = $1 AND contact_address = $2
        """,
        envelope.target_did_aw,
        envelope.sender_address,
    )
    contact = dict(contact)
    assert contact.pop("binding_accepted_at") is not None
    assert contact == {
        "owner_did": envelope.target_did_aw,
        "contact_address": envelope.sender_address,
        "contact_did_aw": envelope.sender_did_aw,
        "binding_controller_did": named_did_key("z6Mkcontroller"),
        "status": "active",
    }


@pytest.mark.asyncio
async def test_phase_b_database_outage_has_stable_retryable_failure() -> None:
    class FailedManager:
        @asynccontextmanager
        async def transaction(self):
            raise DatabaseConnectionError("database unavailable")
            yield

    envelope = _envelope()
    with pytest.raises(FederationAuthorityError) as error:
        await deliver_federated_phase_b(
            _DB(FailedManager()),
            envelope=envelope,
            signature="signed-message",
            recipient={},
            authority_token=None,
            registry_client=None,
        )

    assert error.value.reason == "federation_authority_coordination_unavailable"
    assert error.value.http_status == 503
    assert error.value.retryable is True


@pytest.mark.asyncio
async def test_phase_b_rejects_missing_authority_token_without_effects(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, _token = await _seed_recipient_and_authority(manager, envelope)

    with pytest.raises(FederationAuthorityError) as error:
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=envelope,
            signature="signed-message",
            recipient=recipient,
            authority_token=None,
            registry_client=None,
        )

    assert error.value.reason == "federation_authority_cas_conflict"
    for table in ("message_ingress_receipts", "messages", "contacts"):
        assert await manager.fetch_value(f'SELECT COUNT(*) FROM "aweb".{table}') == 0


@pytest.mark.asyncio
async def test_phase_b_chat_commits_session_message_and_participants(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope(kind="chat")
    recipient, token = await _seed_recipient_and_authority(manager, envelope)

    result = await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-chat",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )

    assert result["session_id"] == envelope.conversation_id
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.chat_messages}} WHERE message_id = $1",
            UUID(envelope.message_id),
        )
        == 1
    )
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.chat_participants}} WHERE session_id = $1",
            UUID(envelope.conversation_id),
        )
        == 2
    )

    contact = await manager.fetch_one(
        """
        SELECT contact_did_aw, binding_controller_did, binding_accepted_at, status
        FROM {{tables.contacts}} WHERE owner_did=$1 AND contact_address=$2
    """,
        envelope.target_did_aw,
        envelope.sender_address,
    )
    assert contact["contact_did_aw"] == envelope.sender_did_aw
    assert contact["binding_controller_did"] == named_did_key("z6Mkcontroller")
    assert contact["binding_accepted_at"] is not None
    assert contact["status"] == "active"


@pytest.mark.asyncio
async def test_phase_b_exact_replay_returns_established_result_without_effects(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    first = await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )
    await manager.execute(
        "DELETE FROM {{tables.contacts}} WHERE owner_did = $1 AND contact_address = $2",
        envelope.target_did_aw,
        envelope.sender_address,
    )
    await manager.execute(
        "UPDATE {{tables.agents}} SET inbound_mode = 'team_and_contacts' WHERE agent_id = $1",
        recipient["agent_id"],
    )
    effect_tables = (
        "contacts",
        "conversations",
        "conversation_participants",
        "messages",
        "message_ingress_receipts",
        "federation_mutation_outbox",
    )
    before = {
        table: await manager.fetch_value(f'SELECT COUNT(*) FROM "aweb".{table}')
        for table in effect_tables
    }

    replay = await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )

    after = {
        table: await manager.fetch_value(f'SELECT COUNT(*) FROM "aweb".{table}')
        for table in effect_tables
    }
    assert replay == first
    assert after == before
    assert after["contacts"] == 0
    assert after["federation_mutation_outbox"] == 1


@pytest.mark.asyncio
async def test_phase_b_waits_for_and_enforces_concurrent_recipient_policy_change(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)

    async with manager.transaction() as policy_tx:
        await policy_tx.execute(
            "UPDATE {{tables.agents}} SET inbound_mode = 'team_and_contacts' WHERE agent_id = $1",
            recipient["agent_id"],
        )
        delivery = asyncio.create_task(
            deliver_federated_phase_b(
                _DB(manager),
                envelope=envelope,
                signature="signed-message",
                recipient=recipient,
                authority_token=token,
                registry_client=None,
            )
        )
        await asyncio.sleep(0.1)
        assert not delivery.done(), (
            "Phase B must wait for the recipient policy row lock"
        )

    with pytest.raises(FederationAuthorityError) as error:
        await delivery
    assert error.value.reason == "recipient_policy_rejected"
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.messages}} WHERE message_id = $1",
            UUID(envelope.message_id),
        )
        == 0
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
@pytest.mark.parametrize("mutation", ["delete", "change_route"])
async def test_phase_b_rechecks_stored_route_after_concurrent_mutation(
    aweb_cloud_db,
    kind: str,
    mutation: str,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope(kind=kind)
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    stored_route_snapshot = await _seed_stored_route(manager, envelope, recipient)
    conversation_id = UUID(str(envelope.conversation_id))

    async with manager.transaction() as route_change:
        if mutation == "delete":
            if kind == "chat":
                await route_change.execute(
                    "DELETE FROM {{tables.chat_participants}} WHERE session_id = $1",
                    conversation_id,
                )
                await route_change.execute(
                    "DELETE FROM {{tables.chat_sessions}} WHERE session_id = $1",
                    conversation_id,
                )
            await route_change.execute(
                "DELETE FROM {{tables.conversations}} WHERE conversation_id = $1",
                conversation_id,
            )
        else:
            await route_change.execute(
                """
                UPDATE {{tables.conversation_participants}}
                SET address = CASE WHEN did = $2 THEN 'changed.example/alice' ELSE address END,
                    delivery_origin = CASE
                        WHEN did = $2 THEN 'https://changed.example'
                        ELSE 'https://changed-target.example'
                    END,
                    transport_hint = CASE
                        WHEN did = $2 THEN 'changed-sender-hint'
                        ELSE 'changed-target-hint'
                    END
                WHERE conversation_id = $1 AND did = ANY($3::text[])
                """,
                conversation_id,
                envelope.sender_did_aw,
                [envelope.sender_did_aw, envelope.target_did_aw],
            )
            if kind == "chat":
                await route_change.execute(
                    """
                    UPDATE {{tables.chat_participants}}
                    SET address = CASE WHEN did = $2 THEN 'changed.example/alice' ELSE address END,
                        delivery_origin = CASE
                            WHEN did = $2 THEN 'https://changed.example'
                            ELSE 'https://changed-target.example'
                        END
                    WHERE session_id = $1 AND did = ANY($3::text[])
                    """,
                    conversation_id,
                    envelope.sender_did_aw,
                    [envelope.sender_did_aw, envelope.target_did_aw],
                )
        delivery = asyncio.create_task(
            deliver_federated_phase_b(
                _DB(manager),
                envelope=envelope,
                signature="signed-message",
                recipient=recipient,
                authority_token=token,
                stored_route_continuation=True,
                stored_route_snapshot=stored_route_snapshot,
                registry_client=None,
            )
        )
        await asyncio.sleep(0.1)
        assert not delivery.done(), "Phase B must wait for stored-route mutation"

    with pytest.raises(FederationAuthorityError) as error:
        await delivery
    assert error.value.reason == "federation_conversation_invalid"
    if mutation == "delete":
        assert (
            await manager.fetch_value(
                "SELECT COUNT(*) FROM {{tables.conversations}} WHERE conversation_id = $1",
                conversation_id,
            )
            == 0
        )
    else:
        assert (
            await manager.fetch_value(
                """
            SELECT address FROM {{tables.conversation_participants}}
            WHERE conversation_id = $1 AND did = $2
            """,
                conversation_id,
                envelope.sender_did_aw,
            )
            == "changed.example/alice"
        )
        changed_target = await manager.fetch_one(
            """
            SELECT delivery_origin, transport_hint
            FROM {{tables.conversation_participants}}
            WHERE conversation_id = $1 AND did = $2
            """,
            conversation_id,
            envelope.target_did_aw,
        )
        assert dict(changed_target) == {
            "delivery_origin": "https://changed-target.example",
            "transport_hint": "changed-target-hint",
        }
    storage_table = "messages" if kind == "mail" else "chat_messages"
    assert (
        await manager.fetch_value(
            f'SELECT COUNT(*) FROM "aweb".{storage_table} WHERE message_id = $1',
            UUID(envelope.message_id),
        )
        == 0
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "store", "participant"),
    [
        ("mail", "conversation", "sender"),
        ("mail", "conversation", "target"),
        ("chat", "conversation", "sender"),
        ("chat", "conversation", "target"),
        ("chat", "chat", "sender"),
        ("chat", "chat", "target"),
    ],
)
async def test_phase_b_rejects_missing_global_stored_route_key(
    aweb_cloud_db,
    kind: str,
    store: str,
    participant: str,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope(kind=kind)
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    snapshot = await _seed_stored_route(manager, envelope, recipient)
    did = envelope.sender_did_aw if participant == "sender" else envelope.target_did_aw
    if store == "conversation":
        await manager.execute(
            """
            UPDATE {{tables.conversation_participants}}
            SET current_did_key = NULL
            WHERE conversation_id = $1 AND did = $2
            """,
            UUID(str(envelope.conversation_id)),
            did,
        )
    else:
        await manager.execute(
            """
            UPDATE {{tables.chat_participants}}
            SET current_did_key = NULL
            WHERE session_id = $1 AND did = $2
            """,
            UUID(str(envelope.conversation_id)),
            did,
        )
    snapshot[store][did]["current_did_key"] = None

    with pytest.raises(FederationAuthorityError) as error:
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=envelope,
            signature="signed-message",
            recipient=recipient,
            authority_token=token,
            stored_route_continuation=True,
            stored_route_snapshot=snapshot,
            registry_client=None,
        )

    assert error.value.reason == "federation_conversation_invalid"
    storage_table = "messages" if kind == "mail" else "chat_messages"
    assert (
        await manager.fetch_value(
            f'SELECT COUNT(*) FROM "aweb".{storage_table} WHERE message_id = $1',
            UUID(envelope.message_id),
        )
        == 0
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
@pytest.mark.parametrize(
    "malformed_route",
    ["target_origin", "sender_transport_hint", "target_transport_hint"],
)
async def test_phase_b_rejects_preexisting_noncanonical_stored_route(
    aweb_cloud_db,
    kind: str,
    malformed_route: str,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope(kind=kind)
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    snapshot = await _seed_stored_route(manager, envelope, recipient)
    conversation_id = UUID(str(envelope.conversation_id))
    sender_did = envelope.sender_did_aw
    target_did = envelope.target_did_aw
    if malformed_route == "target_origin":
        await manager.execute(
            """
            UPDATE {{tables.conversation_participants}}
            SET delivery_origin = 'https://poisoned-target.example'
            WHERE conversation_id = $1 AND did = $2
            """,
            conversation_id,
            target_did,
        )
        snapshot["conversation"][target_did]["delivery_origin"] = (
            "https://poisoned-target.example"
        )
    else:
        did = sender_did if malformed_route.startswith("sender") else target_did
        await manager.execute(
            """
            UPDATE {{tables.conversation_participants}}
            SET transport_hint = 'poisoned-route'
            WHERE conversation_id = $1 AND did = $2
            """,
            conversation_id,
            did,
        )
        snapshot["conversation"][did]["transport_hint"] = "poisoned-route"

    with pytest.raises(FederationAuthorityError) as error:
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=envelope,
            signature="signed-message",
            recipient=recipient,
            authority_token=token,
            stored_route_continuation=True,
            stored_route_snapshot=snapshot,
            registry_client=None,
        )

    assert error.value.reason == "federation_conversation_invalid"


@pytest.mark.asyncio
async def test_phase_b_rejects_preexisting_external_chat_target_origin(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope(kind="chat")
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    snapshot = await _seed_stored_route(manager, envelope, recipient)
    conversation_id = UUID(str(envelope.conversation_id))
    await manager.execute(
        """
        UPDATE {{tables.chat_participants}}
        SET delivery_origin = 'https://poisoned-target.example'
        WHERE session_id = $1 AND did = $2
        """,
        conversation_id,
        envelope.target_did_aw,
    )
    snapshot["chat"][envelope.target_did_aw]["delivery_origin"] = (
        "https://poisoned-target.example"
    )

    with pytest.raises(FederationAuthorityError) as error:
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=envelope,
            signature="signed-message",
            recipient=recipient,
            authority_token=token,
            stored_route_continuation=True,
            stored_route_snapshot=snapshot,
            registry_client=None,
        )

    assert error.value.reason == "federation_conversation_invalid"
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.chat_messages}} WHERE message_id = $1",
            UUID(envelope.message_id),
        )
        == 0
    )


@pytest.mark.asyncio
async def test_phase_b_changed_same_id_conflicts_across_mail_and_chat(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )
    changed = _envelope(message_id=UUID(envelope.message_id), kind="chat")
    changed = changed.model_copy(update={"conversation_id": envelope.conversation_id})

    with pytest.raises(FederationAuthorityError) as error:
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=changed,
            signature="signed-message",
            recipient=recipient,
            authority_token=token,
            registry_client=None,
        )

    assert error.value.reason == "federation_message_replay_conflict"


@pytest.mark.asyncio
async def test_contact_does_not_transfer_when_an_address_is_reassigned(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    first = _envelope()
    recipient, first_token = await _seed_recipient_and_authority(manager, first)
    await deliver_federated_phase_b(
        _DB(manager),
        envelope=first,
        signature="signed-first",
        recipient=recipient,
        authority_token=first_token,
        registry_client=None,
    )

    replacement = _envelope().model_copy(
        update={
            "sender_address": first.sender_address,
            "sender_did_aw": "did:aw:replacement",
            "sender_current_did_key": named_did_key("z6Mkreplacement"),
            "sender_delivery_origin": first.sender_delivery_origin,
        }
    )
    await manager.execute(
        """
        INSERT INTO {{tables.federation_did_checkpoints}} (
            did_aw, seq, entry_hash, state_hash, current_did_key, revision
        ) VALUES ($1, 1, $2, $3, $4, 1)
        """,
        replacement.sender_did_aw,
        "d" * 64,
        "e" * 64,
        replacement.sender_current_did_key,
    )
    await manager.execute(
        """
        UPDATE {{tables.federation_address_authority_cohorts}}
        SET controller_did = 'did:key:z6MktRB6JBz4avjgobHYkr9MWpUPdTcDh5FA336hnTzLTgJi' /* z6Mkreplacementcontroller */,
            bound_did_aw = $2,
            bound_current_did_key = $3,
            checkpoint_entry_hash = $4,
            authoritative_delivery_origin = $5,
            generation = generation + 1,
            authoritative_read_completed_at = clock_timestamp(),
            expires_at = clock_timestamp() + INTERVAL '59 seconds'
        WHERE canonical_address = $1
        """,
        replacement.sender_address,
        replacement.sender_did_aw,
        replacement.sender_current_did_key,
        "d" * 64,
        replacement.sender_delivery_origin,
    )
    replacement_token = AuthoritySecurityToken(
        replacement.sender_address or "", replacement.sender_did_aw, 1, 2
    )

    await deliver_federated_phase_b(
        _DB(manager),
        envelope=replacement,
        signature="signed-replacement",
        recipient=recipient,
        authority_token=replacement_token,
        registry_client=None,
    )

    contact = await manager.fetch_one(
        """
        SELECT contact_did_aw, binding_controller_did
        FROM {{tables.contacts}}
        WHERE owner_did = $1 AND contact_address = $2
        """,
        replacement.target_did_aw,
        replacement.sender_address,
    )
    assert dict(contact) == {
        "contact_did_aw": first.sender_did_aw,
        "binding_controller_did": named_did_key("z6Mkcontroller"),
    }


@pytest.mark.asyncio
async def test_phase_b_forced_failure_rolls_back_every_effect(aweb_cloud_db) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)

    async def fail_before_commit() -> None:
        raise RuntimeError("forced rollback")

    with pytest.raises(RuntimeError, match="forced rollback"):
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=envelope,
            signature="signed-message",
            recipient=recipient,
            authority_token=token,
            before_commit=fail_before_commit,
            registry_client=None,
        )

    for table in ("message_ingress_receipts", "messages", "federation_mutation_outbox"):
        assert (
            await manager.fetch_value(
                f'SELECT COUNT(*) FROM "aweb".{table} WHERE message_id = $1',
                UUID(envelope.message_id),
            )
            == 0
        )
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.conversations}} WHERE conversation_id = $1",
            UUID(envelope.conversation_id),
        )
        == 0
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["exception", "typed_outcome"])
async def test_committed_outbox_retries_after_hook_failure(
    aweb_cloud_db, failure
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )

    async def fail(_event_type, _payload):
        if failure == "exception":
            raise RuntimeError("offline")
        from aweb.hooks import (
            MutationDeliveryOutcome,
            MutationDeliveryStage,
            MutationDeliveryStatus,
        )

        return MutationDeliveryOutcome(
            status=MutationDeliveryStatus.FAILED,
            failed_stages=(MutationDeliveryStage.PUBLICATION,),
        )

    app = SimpleNamespace(state=SimpleNamespace(on_mutation=fail))
    assert await replay_federation_mutation_outbox(app, manager) == 0
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.federation_mutation_outbox}} WHERE delivered_at IS NULL"
        )
        == 1
    )

    delivered = []

    async def succeed(event_type, payload):
        delivered.append((event_type, payload["message_id"]))

    app.state.on_mutation = succeed
    assert await replay_federation_mutation_outbox(app, manager) == 1
    assert delivered == [("message.sent", envelope.message_id)]
    assert (
        await manager.fetch_value(
            "SELECT COUNT(*) FROM {{tables.federation_mutation_outbox}} WHERE delivered_at IS NULL"
        )
        == 0
    )


@pytest.mark.asyncio
async def test_concurrent_outbox_workers_deliver_a_committed_event_once(
    aweb_cloud_db,
) -> None:
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    await deliver_federated_phase_b(
        _DB(manager),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=token,
        registry_client=None,
    )

    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def hold_delivery(_event_type, _payload):
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()

    app = SimpleNamespace(state=SimpleNamespace(on_mutation=hold_delivery))
    first = asyncio.create_task(replay_federation_mutation_outbox(app, manager))
    await entered.wait()
    second = asyncio.create_task(replay_federation_mutation_outbox(app, manager))
    await asyncio.sleep(0.05)

    assert calls == 1
    release.set()
    assert sum(await asyncio.gather(first, second)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
@pytest.mark.parametrize(
    "mode,same_team",
    [("contacts_only", False), ("contacts_only", True), ("team_and_contacts", False)],
)
@pytest.mark.parametrize("multiple", ["", "initial", "after_removal"])
async def test_phase_b_contacts_only_requires_exact_active_contact(
    aweb_cloud_db, kind, mode, same_team, multiple
):
    manager = aweb_cloud_db.aweb_db
    envelope = _envelope(kind=kind)
    recipient, token = await _seed_recipient_and_authority(manager, envelope)
    if multiple != "initial":
        async with manager.transaction() as tx:
            await set_identity_inbound_mode(tx, envelope.target_did_aw, mode)
    if multiple == "initial":
        await manager.execute("""
            INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
            VALUES ('second:beta.example', 'beta.example', 'Second', 'did:key:z6MkjG8Yy91D972irdjSx451mPnPkm2R1MurRhQUFT7gfeJd' /* team2 */)
        """)
        await manager.execute(
            """
            INSERT INTO {{tables.agents}} (team_id, alias, did_key, did_aw, address, identity_scope, inbound_mode, status, name_prefix)
            VALUES ('second:beta.example', 'bob2', $1, $2, $3, 'global', $4, 'retired', $5)
        """,
            envelope.target_current_did_key,
            envelope.target_did_aw,
            envelope.target_address,
            mode,
            member_name_prefix("bob2"),
        )
    if same_team:
        await manager.execute(
            """
            INSERT INTO {{tables.agents}} (team_id, alias, did_key, did_aw, address, identity_scope, inbound_mode, did_aw_verified_key, name_prefix)
            VALUES ('backend:beta.example', 'alice', $1, $2, $3, 'global', 'open', $1, $4)
        """,
            envelope.sender_current_did_key,
            envelope.sender_did_aw,
            envelope.sender_address,
            member_name_prefix("alice"),
        )

    async def deliver(current=envelope, **kwargs):
        return await deliver_federated_phase_b(
            _DB(manager),
            envelope=current,
            signature="signed-message",
            recipient=recipient,
            authority_token=token,
            registry_client=None,
            **kwargs,
        )

    async def refused():
        with pytest.raises(FederationAuthorityError) as error:
            await deliver()
        assert error.value.reason == "recipient_policy_rejected"
        for table in (
            "messages",
            "chat_messages",
            "message_ingress_receipts",
            "federation_mutation_outbox",
        ):
            assert (
                await manager.fetch_value(f'SELECT COUNT(*) FROM "aweb".{table}') == 0
            )

    await refused()
    # An address-only contact, a wrong identity at the right address, a wrong
    # owner, and an inactive exact binding cannot authorize the strict mode.
    await manager.execute(
        """
        INSERT INTO {{tables.contacts}} (owner_did, contact_address)
        VALUES ($1, $2)
    """,
        envelope.target_did_aw,
        envelope.sender_address,
    )
    with pytest.raises(FederationAuthorityError) as legacy:
        await deliver()
    assert legacy.value.reason == "contact_identity_binding_required"
    await manager.execute("""
        UPDATE {{tables.contacts}} SET contact_did_aw='did:aw:wrong',
            binding_controller_did='did:key:z6MkfcXDiqh8kmr8FivsFV3jYSYz5x5Ka1vNTVGnMy9Jn42q' /* z6Mkcontroller */, binding_accepted_at=clock_timestamp()
    """)
    await refused()
    await manager.execute(
        "UPDATE {{tables.contacts}} SET contact_did_aw=$1, status='pending'",
        envelope.sender_did_aw,
    )
    await refused()
    await manager.execute(
        "UPDATE {{tables.contacts}} SET status='active', owner_did='did:aw:wrong-owner'"
    )
    await refused()
    await manager.execute(
        "UPDATE {{tables.contacts}} SET owner_did=$1", envelope.target_did_aw
    )
    accepted = await deliver()
    assert accepted["message_id"] == envelope.message_id
    # Both a new first-contact send and a stored-route continuation recheck
    # policy after deletion. Exact receipt replay retains its established result.
    await manager.execute("DELETE FROM {{tables.contacts}}")
    if multiple == "after_removal":
        await manager.execute("""
            INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
            VALUES ('after:beta.example', 'beta.example', 'After', 'did:key:z6Mkqb733JjXUxfoPDSRtQcu3RzDbnUdno8UpsnFxifcB5R3' /* team-after */)
        """)
        recipient = dict(
            await manager.fetch_one(
                """
            INSERT INTO {{tables.agents}} (team_id, alias, did_key, did_aw, address, identity_scope, inbound_mode, did_aw_verified_key, name_prefix)
            VALUES ('after:beta.example', 'bob-after', $1, $2, $3, 'global', 'open', $1, $4) RETURNING *
        """,
                envelope.target_current_did_key,
                envelope.target_did_aw,
                envelope.target_address,
                member_name_prefix("bob-after"),
            )
        )
    assert await deliver() == accepted

    participants = await manager.fetch_all(
        "SELECT * FROM {{tables.conversation_participants}} WHERE conversation_id=$1",
        UUID(envelope.conversation_id),
    )
    snapshot = {"conversation": {row["did"]: dict(row) for row in participants}}
    if kind == "chat":
        participants = await manager.fetch_all(
            "SELECT * FROM {{tables.chat_participants}} WHERE session_id=$1",
            UUID(envelope.conversation_id),
        )
        snapshot["chat"] = {row["did"]: dict(row) for row in participants}
    continuation = envelope.model_copy(update={"message_id": str(uuid4())})
    with pytest.raises(FederationAuthorityError) as continued:
        await deliver(
            continuation, stored_route_continuation=True, stored_route_snapshot=snapshot
        )
    assert continued.value.reason == "recipient_policy_rejected"

    fresh = envelope.model_copy(
        update={"message_id": str(uuid4()), "conversation_id": str(uuid4())}
    )
    with pytest.raises(FederationAuthorityError) as removed:
        await deliver(fresh)
    assert removed.value.reason == "recipient_policy_rejected"


@pytest.mark.asyncio
async def test_identity_policy_share_locks_allow_opposite_team_deliveries(
    aweb_cloud_db,
):
    from aweb.federation.delivery import _lock_current_recipient, _authorize_policy

    manager = aweb_cloud_db.aweb_db
    forward = _envelope()
    bob, _ = await _seed_recipient_and_authority(manager, forward)
    await manager.execute(
        "UPDATE {{tables.agents}} SET inbound_mode='team_and_contacts' WHERE agent_id=$1",
        bob["agent_id"],
    )
    alice = dict(
        await manager.fetch_one(
            """
        INSERT INTO {{tables.agents}} (team_id, alias, did_key, did_aw, address, identity_scope, inbound_mode, did_aw_verified_key, name_prefix)
        VALUES ('backend:beta.example', 'alice', $1, $2, $3, 'global', 'team_and_contacts', $1, $4)
        RETURNING *
    """,
            forward.sender_current_did_key,
            forward.sender_did_aw,
            forward.sender_address,
            member_name_prefix("alice"),
        )
    )
    # This positive lock-order neighbor needs two admitted current members;
    # identity residence alone is deliberately insufficient for shared-team policy.
    await manager.execute(
        """UPDATE {{tables.agents}} a SET accepted_team_did_key=t.team_did_key
           FROM {{tables.teams}} t WHERE t.team_id=a.team_id
             AND a.agent_id=ANY($1::uuid[])""",
        [bob["agent_id"], alice["agent_id"]],
    )
    reverse = forward.model_copy(
        update={
            "sender_did_aw": forward.target_did_aw,
            "sender_current_did_key": forward.target_current_did_key,
            "sender_address": forward.target_address,
            "target_did_aw": forward.sender_did_aw,
            "target_current_did_key": forward.sender_current_did_key,
            "target_address": forward.sender_address,
        }
    )
    ready = [asyncio.Event(), asyncio.Event()]

    async def check(envelope, recipient, index):
        async with manager.transaction() as tx:
            locked = await _lock_current_recipient(
                tx, envelope=envelope, recipient=recipient
            )
            current = locked.recipient
            ready[index].set()
            await ready[1 - index].wait()
            await _authorize_policy(
                tx,
                envelope=envelope,
                recipient=current,
                stored_route_continuation=False,
                registry_client=None,
            )

    await asyncio.wait_for(
        asyncio.gather(check(forward, bob, 0), check(reverse, alice, 1)), 5
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("marked", [True, False])
async def test_recipient_lock_reads_identity_from_current_storage(
    aweb_cloud_db, marked
):
    from aweb.federation.delivery import _lock_current_recipient

    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, _ = await _seed_recipient_and_authority(manager, envelope)
    await manager.execute("""
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ('second:beta.example', 'beta.example', 'Second', 'did:key:z6MkjG8Yy91D972irdjSx451mPnPkm2R1MurRhQUFT7gfeJd' /* team2 */)
    """)
    await manager.execute(
        """
        INSERT INTO {{tables.agents}} (team_id, alias, did_key, did_aw, identity_scope, inbound_mode, name_prefix)
        VALUES ('second:beta.example', 'bob2', $1, $2, 'global', 'contacts_only', $3)
    """,
        envelope.target_current_did_key,
        envelope.target_did_aw,
        member_name_prefix("bob2"),
    )
    if not marked:
        await manager.execute(
            "UPDATE {{tables.agents}} SET did_aw_verified_key=NULL WHERE agent_id=$1",
            recipient["agent_id"],
        )
    # A stored key-addressed route or minimal lookup result must still discover
    # the live recipient's global identity policy from storage.
    keyed = envelope.model_copy(
        update={"target_did_aw": envelope.target_current_did_key}
    )
    async with manager.transaction() as tx:
        locked = await _lock_current_recipient(
            tx, envelope=keyed, recipient={"agent_id": recipient["agent_id"]}
        )
        current = locked.recipient
    assert current["inbound_mode"] == "contacts_only"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["open", "contacts_only", "unknown"])
async def test_global_recipient_without_stable_did_uses_own_federation_policy(
    aweb_cloud_db, mode
):
    from aweb.federation.delivery import _lock_current_recipient, _authorize_policy

    manager = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, _ = await _seed_recipient_and_authority(manager, envelope)
    if mode == "unknown":
        await manager.execute(
            "ALTER TABLE {{tables.agents}} DROP CONSTRAINT agents_inbound_mode_valid"
        )
    await manager.execute(
        """
        UPDATE {{tables.agents}} SET did_aw=NULL, did_aw_verified_key=NULL, inbound_mode=$2 WHERE agent_id=$1
    """,
        recipient["agent_id"],
        mode,
    )
    keyed = envelope.model_copy(
        update={"target_did_aw": envelope.target_current_did_key}
    )
    async with manager.transaction() as tx:
        locked = await _lock_current_recipient(tx, envelope=keyed, recipient=recipient)
        current = locked.recipient
        if mode == "open":
            await _authorize_policy(
                tx,
                envelope=keyed,
                recipient=current,
                stored_route_continuation=False,
                registry_client=None,
            )
            return
        with pytest.raises(FederationAuthorityError) as refused:
            await _authorize_policy(
                tx,
                envelope=keyed,
                recipient=current,
                stored_route_continuation=False,
                registry_client=None,
            )
        assert refused.value.reason == "recipient_policy_rejected"
    if mode != "contacts_only":
        return
    await manager.execute(
        """
        INSERT INTO {{tables.contacts}} (owner_did, contact_address, contact_did_aw,
            binding_controller_did, binding_accepted_at, status)
        VALUES ($1,$2,$3,'did:key:z6MkfcXDiqh8kmr8FivsFV3jYSYz5x5Ka1vNTVGnMy9Jn42q' /* z6Mkcontroller */,clock_timestamp(),'active')
    """,
        envelope.target_current_did_key,
        envelope.sender_address,
        envelope.sender_did_aw,
    )
    async with manager.transaction() as tx:
        locked = await _lock_current_recipient(tx, envelope=keyed, recipient=recipient)
        current = locked.recipient
        await _authorize_policy(
            tx,
            envelope=keyed,
            recipient=current,
            stored_route_continuation=False,
            registry_client=None,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sender_key,recipient_key,delivered",
    [
        (_AdmissionKey.CURRENT, _AdmissionKey.CURRENT, True),
        (_AdmissionKey.SUPERSEDED, _AdmissionKey.CURRENT, False),
        (_AdmissionKey.CURRENT, _AdmissionKey.SUPERSEDED, False),
    ],
)
async def test_phase_b_shared_team_delivery_requires_both_current_admissions(
    route_pair, sender_key, recipient_key, delivered
):
    # Same-team policy requires actual controller certificates and native
    # admission for BOTH identities (Global And Local Identities
    # (docs/identity-messaging-contract.md:81-109)).
    world = await _registered_routing_pair(route_pair)
    bob = world.target.actor
    target = world.target.node
    alice = await admit_messaging_actor(
        world.target.env,
        alias="shared-sender",
        team_id=bob.team_id,
        address=bob.address.rsplit("/", 1)[0] + "/shared-sender",
        kind=IdentityKind.AGENT,
    )
    await set_messaging_inbound_mode(world.target.env, bob, mode="team_and_contacts")
    if _AdmissionKey.SUPERSEDED in (sender_key, recipient_key):
        name, domain = bob.team_id.split(":", 1)
        controller = await target.registry.ensure_namespace(domain=domain)
        new_key = SigningKey.generate()
        new_did = did_from_public_key(bytes(new_key.verify_key))
        # Controller acts have second precision; order the real act after the
        # real native admission floor, rather than forging a pin or accepted row.
        await asyncio.sleep(1)
        await target.registry_client.rotate_team_key(
            domain,
            name,
            expected_team_did_key=world.target.env.team_did,
            new_team_did_key=new_did,
            namespace_controller_signing_key=bytes(controller),
        )
        world.target.env.team_sk, world.target.env.team_did = bytes(new_key), new_did
        await admit_messaging_actor(
            world.target.env,
            alias="rotation-observer",
            team_id=bob.team_id,
            local=True,
            kind=IdentityKind.AGENT,
        )
        for alias, actor, key_state in (
            ("bob", bob, recipient_key),
            ("shared-sender", alice, sender_key),
        ):
            if key_state is _AdmissionKey.CURRENT:
                previous = json.loads(base64.b64decode(actor.certificate))
                await target.registry_client.revoke_team_certificate(
                    domain,
                    name,
                    team_controller_signing_key=bytes(new_key),
                    certificate_id=previous["certificate_id"],
                )
                readmitted = await admit_messaging_actor(
                    world.target.env,
                    alias=alias,
                    team_id=bob.team_id,
                    existing_identity=actor,
                    kind=IdentityKind.AGENT,
                )
                assert readmitted.agent_id == actor.agent_id
    for actor, key_state in ((alice, sender_key), (bob, recipient_key)):
        row = await target.db.fetch_one(
            "SELECT a.accepted_team_did_key, t.team_did_key FROM {{tables.agents}} a "
            "JOIN {{tables.teams}} t ON t.team_id=a.team_id WHERE a.agent_id=$1",
            UUID(actor.agent_id),
        )
        assert (row["accepted_team_did_key"] == row["team_did_key"]) is (
            key_state is _AdmissionKey.CURRENT
        )
    payload = _federated_mail_payload(
        sender_sk=alice.signing_key,
        sender_did_key=alice.did_key,
        sender_did_aw=alice.stable_id,
        sender_address=alice.address,
        sender_delivery_origin=target.origin,
        target_address=bob.address,
        target_did_aw=bob.stable_id,
        target_did_key=bob.did_key,
        target_delivery_origin=target.origin,
    )
    response = await target.client.post("/v1/federation/messages", json=payload)
    envelope = payload["envelope"]
    if delivered:
        assert response.status_code == 200, response.text
        assert response.json()["message_id"] == envelope["message_id"]
        stored = await target.db.fetch_one(
            "SELECT from_did, to_did, signed_payload, signature FROM {{tables.messages}} "
            "WHERE message_id=$1",
            UUID(envelope["message_id"]),
        )
        assert tuple(stored.values()) == (
            alice.stable_id,
            bob.stable_id,
            envelope["signed_payload"],
            payload["signature"],
        )
    else:
        assert response.status_code == 403, response.text
        assert response.json()["reason"] == "recipient_policy_rejected"
        for table in (
            "messages",
            "message_ingress_receipts",
            "federation_mutation_outbox",
        ):
            assert (
                await target.db.fetch_value(
                    f'SELECT COUNT(*) FROM "aweb".{table} WHERE message_id=$1',
                    UUID(envelope["message_id"]),
                )
                == 0
            )
