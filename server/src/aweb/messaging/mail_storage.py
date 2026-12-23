"""Persist admitted mail; delivery policy belongs to messaging.delivery_policy.

The caller admits the selected identity before creating a conversation or row
under Global And Local Identities (docs/identity-messaging-contract.md:81-109).
Storage receives the attestation unchanged and chooses the persisted content shape.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Any, ClassVar, Mapping, NamedTuple, Protocol
from uuid import UUID, uuid4

from pgdbm import TransactionManager

from aweb.agent_wake import did_wake_key, record_did_wakes
from aweb.attachment_service import attachment_transaction
from aweb.db import TransactionInfra
from aweb.human_kind import human_predicate_sql
from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql
from aweb.messaging.kinds import ContentMode, MessagePriorityValue, MessageKind
from aweb.messaging.message_replay import (
    StoredMessageClaim,
    read_stored_message,
    replay_artifact,
)
from aweb.messaging.sender_address import sender_address_for_storage
from aweb.messaging.thread_evidence import record_thread_evidence, signed_fields
from aweb.messaging.thread_lines import holds, quiet_line_key, record_thread_line
from aweb.messaging.thread_notices import is_thread_state_notice
from aweb.recipient_changes import (
    ChangeTarget,
    append_change_targets,
    did_change_targets,
)
from aweb.service_errors import ServiceError, ValidationError


@dataclass(frozen=True, kw_only=True)
class MailSender:
    did: str
    alias: str | None = None
    address: str | None = None
    agent_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "did", self.did.strip())
        object.__setattr__(self, "address", sender_address_for_storage(self.address))

    @property
    def display_alias(self) -> str:
        return (self.alias or self.address or self.did).strip()


@dataclass(frozen=True, kw_only=True)
class MailRecipient:
    did: str
    alias: str | None = None
    address: str | None = None
    agent_id: str | None = None
    signed_did: str | None = None
    current_did_key: str | None = None
    wake_dids: tuple[str | None, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "did", self.did.strip())

    @property
    def display_alias(self) -> str:
        return (self.alias or self.address or self.did).strip()


@dataclass(frozen=True, kw_only=True)
class MailAttestation:
    signature: str | None = None
    signed_payload: str | None = None
    id_chain: dict | None = None


@dataclass(frozen=True, kw_only=True)
class PlaintextMailContent:
    subject: str
    body: str
    mode: ClassVar[ContentMode] = ContentMode.PLAINTEXT
    version: ClassVar[int] = 1
    envelope: ClassVar[None] = None
    metadata: Mapping[str, Any] = field(default_factory=dict, init=False)


@dataclass(frozen=True, kw_only=True)
class EncryptedMailContent:
    envelope: dict
    metadata: Mapping[str, Any]
    subject: ClassVar[str] = ""
    body: ClassVar[str] = ""
    mode: ClassVar[ContentMode] = ContentMode.ENCRYPTED
    version: ClassVar[int] = 2


class MailContentRequest(Protocol):
    content_mode: str | None
    subject: str
    body: str
    encrypted_envelope: dict | None


def mail_content_for_storage(
    payload: MailContentRequest, *, encrypted_metadata: Mapping[str, Any] | None
) -> PlaintextMailContent | EncryptedMailContent:
    """Keep canonical plaintext storage without narrowing accepted metadata.

    docs/aw-hooks-sot.md:92 retains received metadata in callbacks and signed
    bytes; the messages table's constraints define the two persisted content
    shapes.
    """
    if payload.content_mode == ContentMode.ENCRYPTED:
        if payload.encrypted_envelope is None:
            raise ValidationError("Missing encrypted envelope")
        return EncryptedMailContent(
            envelope=payload.encrypted_envelope, metadata=encrypted_metadata or {}
        )
    return PlaintextMailContent(subject=payload.subject, body=payload.body)


class MailIdAvailability(Enum):
    UNDETERMINED = auto()
    CONFIRMED_UNUSED = auto()


@dataclass(frozen=True, kw_only=True)
class MailStorageInput:
    local_team_id: str | None = None
    sender: MailSender
    recipient: MailRecipient
    content: PlaintextMailContent | EncryptedMailContent
    attestation: MailAttestation
    priority: MessagePriorityValue
    message_id: UUID | None = None
    conversation_id: str | UUID | None = None
    id_availability: MailIdAvailability = MailIdAvailability.UNDETERMINED


class StoredMail(NamedTuple):
    # The attachment transaction wrapper also consumes this pair by index.
    message_id: UUID
    created_at: datetime


def _optional_uuid(value: str | UUID | None, *, field: str) -> UUID | None:
    if value is None or value == "":
        return None
    try:
        return value if isinstance(value, UUID) else UUID(value.strip())
    except (ValueError, AttributeError) as exc:
        raise ValidationError(f"Invalid {field} format") from exc


async def _person_actor(db, *, team_id: str, did: str) -> str | None:
    """The one current human actor whose verified stable ID is did, in team_id.

    It is the actor that the participant stream's recheck admits for a mail
    signed to that ID (routes/mail_changes.py, _attributed_conversation).
    The plain did_aw match lets idx_agents_did_aw serve the read; the
    verified projection decides.
    """
    if not did.startswith("did:aw:"):
        return None
    rows = await db.fetch_all(
        f"""
        SELECT a.agent_id FROM {{{{tables.agents}}}} a
        WHERE a.team_id = $1 AND a.deleted_at IS NULL
          AND a.did_aw = $2
          AND {human_predicate_sql("a")}
          AND {verified_identity_field_sql(IdentityProjectionField.STABLE_DID, agent="a")} = $2
        LIMIT 2
        """,
        team_id,
        did,
    )
    return str(rows[0]["agent_id"]) if len(rows) == 1 else None


@attachment_transaction("mail")
async def store_mail(db, *, message: MailStorageInput) -> StoredMail:
    """Write one already admitted mail and retain its exact attestation.

    created_at records server receipt; the signed payload keeps sender time
    (docs/mail-and-chat.md:309-312). Idempotent storage never emits a new wake.
    """
    if not isinstance(message.id_availability, MailIdAvailability):
        raise TypeError("Choose a named MailIdAvailability before storing mail.")
    if not message.sender.did.strip():
        raise ValidationError("Missing from_did")
    if not message.recipient.did.strip():
        raise ValidationError("Missing to_did")
    # Every stored mail belongs to a conversation: the person's change watch
    # hears a mail only through its conversation (below), and every caller
    # gives one. No request reaches this without one, so it is a server bug.
    if message.conversation_id is None or str(message.conversation_id).strip() == "":
        raise ValueError("store_mail requires a conversation ID")
    conversation_id = _optional_uuid(message.conversation_id, field="conversation_id")
    message_id = message.message_id or uuid4()
    created_at = datetime.now(timezone.utc)
    aweb_db = db.get_manager("aweb")
    if not isinstance(aweb_db, TransactionManager):
        async with aweb_db.transaction() as tx:
            return await store_mail(TransactionInfra(db, tx), message=message)
    if (
        message.message_id is not None
        and message.id_availability is MailIdAvailability.UNDETERMINED
    ):
        existing = await read_stored_message(
            db,
            claim=StoredMessageClaim(
                kind=MessageKind.MAIL,
                message_id=message_id,
                sender_did=message.sender.did,
                conversation_id=conversation_id,
                artifact=replay_artifact(
                    content_mode=message.content.mode,
                    encrypted_envelope=message.content.envelope,
                    signature=message.attestation.signature,
                    signed_payload=message.attestation.signed_payload,
                ),
            ),
        )
        existing.refuse_conflicting_message_id()
        if existing.message is not None:
            return StoredMail(
                existing.message["message_id"], existing.message["created_at"]
            )
    # A validated succession can route to a successor while preserving the
    # predecessor as the original signed target.
    to_did = message.recipient.signed_did or message.recipient.did
    notice = await is_thread_state_notice(
        aweb_db,
        body=message.content.body,
        subject=message.content.subject,
        content_mode=message.content.mode,
        signature=message.attestation.signature,
        signed_payload=message.attestation.signed_payload,
        message_id=message_id,
        conversation_id=conversation_id,
        from_did=message.sender.did,
        to_did=to_did,
    )
    line_fields = signed_fields(
        {
            "message_id": message_id,
            "conversation_id": conversation_id,
            "content_mode": message.content.mode,
            "signature": message.attestation.signature,
            "signed_payload": message.attestation.signed_payload,
        }
    )
    line_key = await quiet_line_key(
        aweb_db,
        fields=line_fields,
        conversation_id=conversation_id,
        sender_did=message.sender.did,
        recipient_did=to_did,
    )
    # A quiet line is no message: it wakes nobody, as a state notice.
    passive = notice or line_key is not None
    sender_agent_id = _optional_uuid(message.sender.agent_id, field="from_agent_id")
    recipient_agent_id = _optional_uuid(message.recipient.agent_id, field="to_agent_id")
    if sender_agent_id is not None and recipient_agent_id is not None:
        own_send = sender_agent_id == recipient_agent_id
    else:
        own_send = message.sender.did in (
            message.recipient.did,
            message.recipient.current_did_key,
        )
    row = await aweb_db.fetch_one(
        """
        INSERT INTO {{tables.messages}}
            (message_id, from_did, to_did, from_alias, from_address, to_alias, subject, body,
             priority, team_id, from_agent_id, to_agent_id, signature, signed_payload, created_at,
             conversation_id, message_version, content_mode, encrypted_envelope,
             encrypted_ciphertext, encrypted_key_wraps, encrypted_ciphertext_hash, encrypted_ciphertext_size,
             encrypted_key_wraps_hash, encrypted_inner_header_hash, encrypted_suite, encrypted_signing_key_id,
             signed_envelope_hash, id_chain, thread_state_notice, own_send, thread_line_key)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                $17, $18, $19::jsonb, $20, $21::jsonb, $22, $23, $24, $25, $26, $27, $28, $29::jsonb, $30, $31,
                $32)
        RETURNING message_id, created_at
        """,
        message_id,
        message.sender.did,
        to_did,
        message.sender.display_alias,
        message.sender.address,
        message.recipient.display_alias,
        message.content.subject,
        message.content.body,
        message.priority,
        message.local_team_id,
        sender_agent_id,
        recipient_agent_id,
        message.attestation.signature,
        message.attestation.signed_payload,
        created_at,
        conversation_id,
        message.content.version,
        message.content.mode,
        json.dumps(message.content.envelope, sort_keys=True, separators=(",", ":"))
        if message.content.envelope is not None
        else None,
        message.content.metadata.get("encrypted_ciphertext"),
        json.dumps(
            message.content.metadata.get("encrypted_key_wraps"),
            sort_keys=True,
            separators=(",", ":"),
        )
        if message.content.metadata.get("encrypted_key_wraps") is not None
        else None,
        message.content.metadata.get("encrypted_ciphertext_hash"),
        message.content.metadata.get("encrypted_ciphertext_size"),
        message.content.metadata.get("encrypted_key_wraps_hash"),
        message.content.metadata.get("encrypted_inner_header_hash"),
        message.content.metadata.get("encrypted_suite"),
        message.content.metadata.get("encrypted_signing_key_id"),
        message.content.metadata.get("signed_envelope_hash"),
        json.dumps(message.attestation.id_chain)
        if message.attestation.id_chain is not None
        else None,
        notice,
        own_send,
        line_key,
    )
    if not row:
        raise ServiceError("Failed to create message")
    if line_key is not None and holds(line_fields):
        await record_thread_line(
            aweb_db,
            conversation_id=conversation_id,
            key=line_key,
            message_id=row["message_id"],
            created_at=row["created_at"],
        )
    await record_thread_evidence(
        aweb_db,
        {
            "message_id": row["message_id"],
            "conversation_id": conversation_id,
            "created_at": row["created_at"],
            "content_mode": message.content.mode,
            "signature": message.attestation.signature,
            "signed_payload": message.attestation.signed_payload,
        },
    )

    changes: list[ChangeTarget] = []
<<<<<<< HEAD
    if conversation_id is not None and message.local_team_id:
=======
    if message.local_team_id:
>>>>>>> origin/one-organisation
        # Alias and ID routes to a person store no recipient actor. The
        # person's passive change still names their one current actor in
        # this team, so their participant stream hears an agent's mail and
        # an agent's resolve or reopen (routes/mail_changes.py).
        recipient_actor = message.recipient.agent_id or await _person_actor(
            aweb_db, team_id=message.local_team_id, did=to_did
        )
        for actor_id, did in dict.fromkeys(
            (
                (message.sender.agent_id, message.sender.did),
                (recipient_actor, to_did),
            )
        ):
            if actor_id:
                changes.append(
                    ChangeTarget(
                        did_wake_key(did),
                        "passive_mail",
                        message_id,
                        conversation_id,
                        message.local_team_id,
                        UUID(str(actor_id)),
                    )
                )
    wake_dids = tuple(did for did in message.recipient.wake_dids if did)
    if not passive:
        changes.extend(
            did_change_targets(
                wake_dids,
                "mail",
                message_id,
                conversation_id=conversation_id,
                team_id=message.local_team_id,
            )
        )
    await append_change_targets(aweb_db, changes)
    if not passive:
        record_did_wakes(wake_dids, "mail")
    return StoredMail(UUID(str(row["message_id"])), row["created_at"])
