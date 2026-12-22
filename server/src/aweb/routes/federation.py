from __future__ import annotations

from aweb.messaging.kinds import MessageKind
from aweb.messaging.message_replay import (
    StoredFederationReceipt,
    established_federation_receipt,
)

import logging
from uuid import UUID, uuid4

from awid.federation_errors import FederationAuthorityError
from awid.log import canonical_server_origin
from awid.registry import Address
from aweb.service_errors import ConflictError
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from aweb.client_address import request_client_address
from aweb.application_state import (
    RegistryClientUnavailable,
    application_registry_client,
)
from aweb.message_vocabulary import MessageInputSource, observe_message_vocabulary
from aweb.agent_wake import agent_wake_publisher, agent_wake_scope
from aweb.awid_error_handling import AWID_DEPENDENCY_ERRORS
from aweb.connection_scope import database_connection_error
from aweb.deps import get_db
from aweb.federation.authority import AuthorityClaim
from aweb.federation.delivery import (
    deliver_federated_phase_b,
    federation_envelope_hash,
    replay_federation_mutation_outbox,
)
from aweb.federation.envelope import (
    FederatedDeliveryRequest,
    FederationEnvelope,
    FederationEnvelopeError,
    verify_federation_envelope_integrity,
    require_fresh_federation_envelope,
)
from aweb.federation.errors import authority_error_body
from aweb.federation.origins import public_origins as _public_origins
from aweb.id_chain_auth import authenticate_id_chain
from aweb.identity_binding import verify_identity_binding
from aweb.member_team_key import read_participant_identity_projection
from aweb.messaging.address_auth import local_recipient_for_address_binding
from aweb.messaging.recipient import Recipient

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/federation", tags=["aweb-federation"])


def _split_address(address: str) -> tuple[str, str]:
    if address.count("/") != 1:
        raise FederationAuthorityError("federation_envelope_invalid")
    domain, name = address.split("/", 1)
    if not domain.strip() or not name.strip():
        raise FederationAuthorityError("federation_envelope_invalid")
    return domain.strip(), name.strip()


def _is_local_did_key(value: str | None) -> bool:
    return str(value or "").strip().startswith("did:key:")


def _validate_stored_current_key(
    *,
    did_aw: str,
    current_did_key: str,
    participant: dict | None,
    mismatch_reason: str,
) -> None:
    stable_did = str(did_aw or "").strip()
    expected_key = str(current_did_key or "").strip()
    if _is_local_did_key(stable_did):
        if expected_key != stable_did:
            raise FederationAuthorityError(mismatch_reason)
        return
    stored_key = str((participant or {}).get("current_did_key") or "").strip()
    if not stored_key or stored_key != expected_key:
        raise FederationAuthorityError(mismatch_reason)


def _validate_stored_current_keys(
    envelope: FederationEnvelope, participants: dict[str, dict]
) -> None:
    _validate_stored_current_key(
        did_aw=envelope.sender_did_aw,
        current_did_key=envelope.sender_current_did_key,
        participant=participants.get(envelope.sender_did_aw),
        mismatch_reason="sender_current_key_mismatch",
    )
    _validate_stored_current_key(
        did_aw=envelope.target_did_aw,
        current_did_key=envelope.target_current_did_key,
        participant=participants.get(envelope.target_did_aw),
        mismatch_reason="recipient_current_key_mismatch",
    )


async def _stored_route_participants(
    db, envelope: FederationEnvelope
) -> dict[str, dict | None] | None:
    if not envelope.conversation_id:
        return None
    manager = db.get_manager("aweb")
    conversation = await manager.fetch_one(
        """
        SELECT conversation_type, status
        FROM {{tables.conversations}}
        WHERE conversation_id = $1
        """,
        UUID(envelope.conversation_id),
    )
    if conversation is None:
        return None
    if (
        conversation["conversation_type"] != envelope.type
        or conversation["status"] != "active"
    ):
        raise FederationAuthorityError("federation_conversation_invalid")
    rows = await manager.fetch_all(
        """
        SELECT did, address, delivery_origin, current_did_key, transport_hint
        FROM {{tables.conversation_participants}}
        WHERE conversation_id = $1
          AND did = ANY($2::text[])
        """,
        UUID(envelope.conversation_id),
        [envelope.sender_did_aw, envelope.target_did_aw],
    )
    by_did = {row["did"]: dict(row) for row in rows}
    if set(by_did) != {envelope.sender_did_aw, envelope.target_did_aw}:
        raise FederationAuthorityError("federation_conversation_invalid")
    _validate_stored_current_keys(envelope, by_did)
    if envelope.type == "chat":
        session = await manager.fetch_one(
            "SELECT 1 FROM {{tables.chat_sessions}} WHERE session_id = $1",
            UUID(envelope.conversation_id),
        )
        if session is None:
            raise FederationAuthorityError("federation_conversation_invalid")
        chat_rows = await manager.fetch_all(
            """
            SELECT did, address, delivery_origin, current_did_key
            FROM {{tables.chat_participants}}
            WHERE session_id = $1 AND did = ANY($2::text[])
            """,
            UUID(envelope.conversation_id),
            [envelope.sender_did_aw, envelope.target_did_aw],
        )
        chat_by_did = {row["did"]: dict(row) for row in chat_rows}
        if set(chat_by_did) != {envelope.sender_did_aw, envelope.target_did_aw}:
            raise FederationAuthorityError("federation_conversation_invalid")
        _validate_stored_current_keys(envelope, chat_by_did)
    else:
        chat_by_did = None
    return {"conversation": by_did, "chat": chat_by_did}


async def _resolve_target_identity(
    registry_client,
    envelope: FederationEnvelope,
    *,
    stored_route_continuation: bool,
) -> Address | None:
    if stored_route_continuation:
        return None
    domain, name = _split_address(envelope.target_address)
    # Admission can cache an address before its delivery origin is published.
    # Refresh failed route facts once, retaining cached successful validation.
    for fresh in (False, True):
        try:
            resolve = (
                registry_client.resolve_address_fresh
                if fresh
                else registry_client.resolve_address
            )
            resolved = await resolve(domain, name)
        except AWID_DEPENDENCY_ERRORS as exc:
            logger.warning(
                "AWID registry dependency failed for federation target identity resolution",
                exc_info=True,
            )
            raise FederationAuthorityError(
                "federation_authority_coordination_unavailable"
            ) from exc
        except Exception as exc:
            lost = database_connection_error(exc)
            if lost is not None:
                logger.warning(
                    "database_unavailable during federation target identity resolution (%s)",
                    type(lost).__name__,
                )
            else:
                logger.exception(
                    "Unexpected AWID registry dependency error for federation target identity resolution"
                )
            raise FederationAuthorityError(
                "federation_authority_coordination_unavailable"
            ) from exc
        try:
            _validate_target_identity(resolved, envelope)
        except FederationAuthorityError:
            if fresh:
                raise
        else:
            return resolved
    return None


def _validate_target_identity(resolved, envelope: FederationEnvelope) -> None:
    if resolved is None:
        raise FederationAuthorityError("recipient_identity_not_found")
    if resolved.did_aw != envelope.target_did_aw:
        raise FederationAuthorityError("recipient_address_did_mismatch")
    if resolved.current_did_key != envelope.target_current_did_key:
        raise FederationAuthorityError("recipient_current_key_mismatch")
    delivery = getattr(resolved, "delivery", None)
    try:
        origin = canonical_server_origin(str(getattr(delivery, "origin", "") or ""))
    except Exception as exc:
        raise FederationAuthorityError("recipient_route_missing") from exc
    if origin != envelope.target_delivery_origin:
        raise FederationAuthorityError("recipient_route_mismatch")


async def _established_replay_receipt(
    db,
    *,
    envelope: FederationEnvelope,
    envelope_hash: str,
) -> StoredFederationReceipt | None:
    try:
        row = await db.get_manager("aweb").fetch_one(
            """
            SELECT envelope_hash, canonical_metadata, storage_kind,
                   legacy_unreplayable, established_result
            FROM {{tables.message_ingress_receipts}}
            WHERE message_id = $1
            """,
            UUID(envelope.message_id),
        )
    except Exception as exc:
        raise FederationAuthorityError(
            "federation_authority_coordination_unavailable"
        ) from exc
    return established_federation_receipt(
        row, envelope_hash=envelope_hash, kind=MessageKind(envelope.type)
    )


def _stable_envelope_error(exc: FederationEnvelopeError) -> FederationAuthorityError:
    detail = str(exc).lower()
    if any(
        marker in detail
        for marker in (
            "timestamp",
            "skew",
            "expired",
            "expiration",
            "created_at",
            "too far in the future",
        )
    ):
        return FederationAuthorityError("federation_timestamp_invalid")
    if "signature" in detail:
        return FederationAuthorityError("federation_signature_invalid")
    if "sender address" in detail or "signed_payload from does not match" in detail:
        return FederationAuthorityError("sender_address_wrapper_mismatch")
    return FederationAuthorityError("federation_envelope_invalid")


def _stable_error_response(
    request: Request, error: FederationAuthorityError
) -> JSONResponse:
    correlation_id = request.headers.get("X-Correlation-ID") or str(uuid4())
    headers = {"Retry-After": "1"} if error.retry_after_required else None
    return JSONResponse(
        status_code=error.http_status,
        content=authority_error_body(error, correlation_id=correlation_id),
        headers=headers,
    )


async def _local_envelope_recipient(
    db, *, envelope: FederationEnvelope, address_binding: Address | None
) -> Recipient:
    """Residence for a validated address or an already-authorized participant.

    Continuations (docs/identity-messaging-contract.md:315-320) makes exact-DID residence
    independent of team membership. Neither read grants a team actor.
    """
    if address_binding is not None:
        recipient = await local_recipient_for_address_binding(
            db,
            did_aw=address_binding.did_aw,
            current_did_key=address_binding.current_did_key,
            address=envelope.target_address,
        )
    else:
        try:
            projection = await read_participant_identity_projection(
                db, participant_did=envelope.target_did_aw
            )
        except ConflictError as exc:
            raise FederationAuthorityError("federation_conversation_invalid") from exc
        recipient = (
            Recipient.from_local_projection(projection)
            if projection is not None
            else None
        )
    if recipient is None:
        raise FederationAuthorityError("recipient_identity_not_found")
    if (
        str(recipient.get("did_key") or "").strip()
        and str(recipient.get("did_key")).strip() != envelope.target_current_did_key
    ):
        raise FederationAuthorityError("recipient_current_key_mismatch")
    return recipient


async def _verified_delivery_replay(
    request: Request, *, payload: FederatedDeliveryRequest, db
) -> tuple[FederationEnvelope, str, StoredFederationReceipt | None]:
    """Verify integrity and require age only without an exact plaintext receipt.

    Receiver-Wide Replay And Contact Compatibility
    (docs/identity-messaging-contract.md:340-372); Antares69b3a50a. Current
    authority is still checked by the caller and rechecked under Phase-B locks.
    Encrypted integrity verification retains its ordinary ingestion window.
    """
    try:
        envelope = verify_federation_envelope_integrity(
            payload.envelope,
            payload.signature,
        )
    except FederationEnvelopeError as exc:
        raise _stable_envelope_error(exc) from exc
    observe_message_vocabulary(
        source=MessageInputSource.FEDERATION_INGRESS,
        content_mode=envelope.content_mode,
        priority=envelope.priority,
    )
    if envelope.target_delivery_origin not in _public_origins(request):
        raise FederationAuthorityError("target_route_mismatch")

    ingress_envelope_hash = federation_envelope_hash(envelope, payload.signature)
    replay_conflict = None
    try:
        established_replay = await _established_replay_receipt(
            db, envelope=envelope, envelope_hash=ingress_envelope_hash
        )
    except FederationAuthorityError as exc:
        if exc.reason != "federation_message_replay_conflict":
            raise
        # A changed artifact is a new attestation, even when its ID collides.
        # A fresh collision keeps the existing replay-conflict refusal.
        replay_conflict = exc
        established_replay = None
    if established_replay is None:
        try:
            require_fresh_federation_envelope(envelope)
        except FederationEnvelopeError as exc:
            raise _stable_envelope_error(exc) from exc
    if replay_conflict is not None:
        raise replay_conflict
    return envelope, ingress_envelope_hash, established_replay


@router.post("/messages")
async def receive_federated_message(
    request: Request,
    payload: FederatedDeliveryRequest,
    db=Depends(get_db),
):
    try:
        try:
            registry_client = application_registry_client(request.app.state)
        except RegistryClientUnavailable as exc:
            raise FederationAuthorityError(
                "federation_authority_coordination_unavailable"
            ) from exc
        (
            envelope,
            ingress_envelope_hash,
            established_replay,
        ) = await _verified_delivery_replay(request, payload=payload, db=db)
        if established_replay is not None:
            metadata = established_replay.metadata
            envelope = envelope.model_copy(
                update={
                    "sender_address": metadata.get("sender_address"),
                    "sender_delivery_origin": metadata.get("sender_delivery_origin"),
                    "target_address": metadata.get("target_address")
                    or envelope.target_address,
                }
            )
            stored_participants = None
        else:
            stored_route_snapshot = await _stored_route_participants(db, envelope)
        if established_replay is not None:
            stored_route_snapshot = None
        stored_participants = (
            stored_route_snapshot["conversation"]
            if stored_route_snapshot is not None
            else None
        )
        stored_route = stored_route_snapshot is not None
        sender_participant = (
            stored_participants.get(envelope.sender_did_aw)
            if stored_participants is not None
            else None
        )
        if stored_participants is not None:
            target_participant = stored_participants[envelope.target_did_aw]
            stored_target_address = str(target_participant.get("address") or "").strip()
            if not stored_target_address:
                raise FederationAuthorityError("recipient_route_missing")
            if envelope.target_address not in {
                stored_target_address,
                envelope.target_did_aw,
            }:
                raise FederationAuthorityError("recipient_route_mismatch")
            envelope = envelope.model_copy(
                update={"target_address": stored_target_address}
            )
        authority_token = None
        if envelope.sender_did_aw.startswith("did:aw:"):
            sender_address = (
                envelope.sender_address
                or str((sender_participant or {}).get("address") or "").strip()
            )
            if not sender_address:
                raise FederationAuthorityError("sender_address_required")
            sender_origin = envelope.sender_delivery_origin
            if sender_origin is None and sender_participant is not None:
                sender_origin = (
                    str(sender_participant.get("delivery_origin") or "").strip() or None
                )
            authority = getattr(request.app.state, "federation_authority", None)
            if authority is None:
                raise FederationAuthorityError(
                    "federation_authority_coordination_unavailable"
                )
            authorized = await authority.authorize(
                AuthorityClaim(
                    canonical_address=sender_address,
                    did_aw=envelope.sender_did_aw,
                    current_did_key=envelope.sender_current_did_key,
                    delivery_origin=sender_origin or "",
                ),
                source_ip=request_client_address(request),
            )
            authority_token = getattr(authorized, "token", authorized)
            envelope = envelope.model_copy(
                update={
                    "sender_address": getattr(
                        authorized, "canonical_address", sender_address
                    ),
                    "sender_delivery_origin": getattr(
                        authorized, "delivery_origin", sender_origin
                    ),
                }
            )
        else:
            if envelope.sender_current_did_key != envelope.sender_did_aw:
                raise FederationAuthorityError("local_sender_route_mismatch")
            if established_replay is None:
                if not stored_route or sender_participant is None:
                    raise FederationAuthorityError("local_sender_route_mismatch")
                for actual, stored in (
                    (envelope.sender_address, sender_participant.get("address")),
                    (
                        envelope.sender_delivery_origin,
                        sender_participant.get("delivery_origin"),
                    ),
                ):
                    if actual is not None and str(actual) != str(stored or ""):
                        raise FederationAuthorityError("local_sender_route_mismatch")
                envelope = envelope.model_copy(
                    update={
                        "sender_address": str(
                            sender_participant.get("address") or ""
                        ).strip()
                        or None,
                        "sender_delivery_origin": str(
                            sender_participant.get("delivery_origin") or ""
                        ).strip()
                        or None,
                    }
                )

        # The preserved sender signature and Phase-A authority above establish
        # the author. Bind the adjacent proof to that author, not this server.
        if _is_local_did_key(envelope.sender_did_aw):
            binding = await verify_identity_binding(
                request, did_key=envelope.sender_current_did_key
            )
            await authenticate_id_chain(request, binding)
        else:
            async with authority.received_registry_client(
                authority_token,
                envelope.sender_current_did_key,
                getattr(request.app.state, "redis", None),
            ) as foreign_registry:
                binding = await verify_identity_binding(
                    request,
                    did_key=envelope.sender_current_did_key,
                    did_aw=envelope.sender_did_aw,
                    address=envelope.sender_address or "",
                    fresh=True,
                    registry_client=foreign_registry,
                )
                await authenticate_id_chain(
                    request, binding, registry_client=foreign_registry
                )

        if established_replay is not None:
            with agent_wake_scope(agent_wake_publisher(request.app.state)):
                result = await deliver_federated_phase_b(
                    db,
                    envelope=envelope,
                    signature=payload.signature,
                    id_chain=getattr(request.state, "id_chain", None),
                    recipient={},
                    authority_token=authority_token,
                    registry_client=registry_client,
                    envelope_hash_override=ingress_envelope_hash,
                )
            return result

        address_binding = await _resolve_target_identity(
            registry_client,
            envelope,
            stored_route_continuation=stored_route,
        )
        recipient = await _local_envelope_recipient(
            db, envelope=envelope, address_binding=address_binding
        )
        if _is_local_did_key(envelope.target_did_aw) and not stored_route:
            raise FederationAuthorityError("local_recipient_route_missing")
        with agent_wake_scope(agent_wake_publisher(request.app.state)):
            result = await deliver_federated_phase_b(
                db,
                envelope=envelope,
                signature=payload.signature,
                id_chain=getattr(request.state, "id_chain", None),
                recipient=recipient,
                authority_token=authority_token,
                registry_client=registry_client,
                domain_authority=getattr(
                    request.app.state, "federation_authority", None
                ),
                source_ip=request_client_address(request),
                stored_route_continuation=stored_route,
                stored_route_snapshot=stored_route_snapshot,
                envelope_hash_override=ingress_envelope_hash,
            )
        try:
            await replay_federation_mutation_outbox(
                request.app,
                db.get_manager("aweb"),
                limit=100,
            )
        except Exception:
            logger.exception(
                "Federation delivery committed but immediate mutation outbox replay failed"
            )
        return result
    except FederationAuthorityError as exc:
        return _stable_error_response(request, exc)
