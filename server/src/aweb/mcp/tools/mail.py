"""MCP tools for async mail messaging."""

from __future__ import annotations

from dataclasses import replace

from aweb.messaging.kinds import ContentMode

from aweb.messaging.kinds import MessageKind, MessagePriority
from aweb.mcp.tools.errors import messaging_tool
from aweb.messaging.sender_reading import SenderReading, sender_readings
from aweb.messaging.mail_attribution import incoming_mail_sql
from aweb.messaging.thread_notices import UNREAD_MAIL_SQL

from aweb.identity_auth_deps import participant_dids

from aweb.attachments import readable_attachments

import json
import uuid as uuid_mod
from datetime import datetime, timezone


from fastapi import HTTPException

from awid.federation_errors import FederationAuthorityError
from aweb.mcp.auth import current_agent_wake_publisher, get_auth
from aweb.mcp.mutations import current_mutation_callback
from aweb.mcp.signing import (
    HostedMessageDecryptor,
    HostedMessageDecryptionError,
    HostedMessageDecryptionResult,
    HostedMessageEncryptor,
    HostedMessageEncryptionError,
    HostedMessageSigner,
    HostedMessageSigningError,
    decrypt_hosted_message_row,
    encrypt_hosted_message,
    sign_hosted_message,
)
from aweb.mcp.tools.federation import (
    mcp_sender_budget_key,
    mcp_messaging_auth,
    mcp_messaging_runtime,
)
from aweb.mcp.tools._common import told_of_sender
from aweb.mcp.tools.refusals import SendRefusalMode, send_refusal
from aweb.messaging import mail_send
from aweb.messaging.mail_ack import acknowledge_mail
from aweb.messaging.sender_address import sender_address as _sender_address
from aweb.messaging.address_auth import local_recipient_for_own_route
from aweb.messaging.handle_addresses import normalize_hosted_handle_reference
from aweb.messaging.messages import (
    utc_iso as _utc_iso,
)
from aweb.messaging.mail_routing import (
    participant_is_remote,
    recipient_for_conversation_participant,
    remote_recipient_from_participant,
)
from aweb.messaging.mail_models import SendMessageRequest
from aweb.service_errors import ServiceError


@messaging_tool
async def list_threads(
    db,
    *,
    limit: int = 50,
    cursor: str = "",
    participant_did: str = "",
    participant_address: str = "",
) -> str:
    from aweb.routes.conversations import list_conversations_for_auth

    auth = get_auth()
    try:
        response = await list_conversations_for_auth(
            db,
            mcp_messaging_auth(auth),
            conversation_type="mail",
            limit=limit,
            cursor=cursor or None,
            participant_did=participant_did or None,
            participant_address=participant_address or None,
        )
    except HTTPException as exc:
        return json.dumps({"error": exc.detail})
    threads = response.conversations
    shown = {
        message_id
        for thread in threads
        for message_id in (thread.first_message_id, thread.last_message_id)
        if message_id
    }
    rows = await db.get_manager("aweb").fetch_all(
        """
        SELECT message_id, conversation_id, team_id, from_agent_id, from_did,
               from_address, signature, signed_payload, content_mode, encrypted_envelope
        FROM {{tables.messages}} WHERE message_id = ANY($1::uuid[])
        """,
        [uuid_mod.UUID(message_id) for message_id in shown],
    )
    readings = await sender_readings(
        auth.request,
        db,
        rows,
        kind=MessageKind.MAIL,
        own_did_keys=[auth.did_key],
    )
    by_id = {
        str(row["message_id"]): reading
        for row, reading in zip(rows, readings, strict=True)
    }
    # The evidence is for a reader that verifies signatures; this one does not.
    answer = response.model_dump(
        exclude={"conversations": {"__all__": {"state_evidence", "thread_lines"}}}
    )
    answer["conversations"] = [
        _thread_told_of_senders(
            item, by_id[thread.first_message_id], by_id[thread.last_message_id]
        )
        for item, thread in zip(answer["conversations"], threads, strict=True)
    ]
    return json.dumps(answer)


def _thread_told_of_senders(
    item: dict, first: SenderReading, last: SenderReading
) -> dict:
    """The title is the first mail's words; the subject and preview, the last's."""
    return told_of_sender(
        {
            **item,
            "title": "" if first.withheld else item["title"],
            "title_verification_status": first.status.value,
            "title_sender_notice": first.notice,
        },
        last,
    )


VALID_PRIORITIES: set[str] = {priority.value for priority in MessagePriority}


def mcp_mail_message_from_row(
    row: dict,
    *,
    reading: SenderReading,
    include_bodies: bool = True,
    hosted_plaintext=None,
) -> dict:
    content_mode = str(row.get("content_mode") or ContentMode.PLAINTEXT)
    encrypted = content_mode == ContentMode.ENCRYPTED
    decryptable = (
        bool(getattr(hosted_plaintext, "decryptable", False)) if encrypted else True
    )
    read_at = _utc_iso(row["read_at"]) if row.get("read_at") is not None else None
    msg: dict = {
        "message_id": str(row["message_id"]),
        "conversation_id": str(row["conversation_id"])
        if row.get("conversation_id")
        else None,
        "from_agent_id": (
            str(row["from_agent_id"]) if row.get("from_agent_id") else None
        ),
        "from_alias": row["from_alias"],
        "from_address": row["from_address"] or "",
        "to_alias": row["to_alias"],
        "subject": (
            getattr(hosted_plaintext, "subject", "")
            if encrypted and decryptable
            else ("" if encrypted else row["subject"])
        ),
        "priority": row["priority"],
        "read": read_at is not None,
        "read_at": read_at,
        "created_at": _utc_iso(row["created_at"]),
        "to_did": row.get("to_did"),
        "content_mode": content_mode,
        "message_version": int(row.get("message_version") or (2 if encrypted else 1)),
        "encrypted": encrypted,
        "decryptable": decryptable,
    }
    if encrypted and decryptable and include_bodies:
        msg.update(readable_attachments(getattr(hosted_plaintext, "attachments", None)))
        if not getattr(hosted_plaintext, "attachments_available", True):
            msg.update({"attachments": [], "attachments_available": False})
    else:
        msg.update({"attachments": [], "attachments_available": not encrypted})
    if include_bodies:
        msg["body"] = (
            getattr(hosted_plaintext, "body", "")
            if encrypted and decryptable
            else ("" if encrypted else row["body"])
        )
    if encrypted:
        notice = getattr(hosted_plaintext, "content_notice", None)
        msg["content_notice"] = notice or (
            None
            if decryptable
            else (
                "Encrypted message content is not available through hosted MCP; "
                "read it in a local client that holds the identity encryption key."
            )
        )
    if row.get("from_did"):
        msg["from_did"] = row["from_did"]
    if not encrypted and row.get("signature"):
        msg["signature"] = row["signature"]
    if not encrypted and row.get("signed_payload"):
        msg["signed_payload"] = row["signed_payload"]
    return told_of_sender(msg, reading)


def _signed_recipient(recipient_ref: str, recipient_alias: str) -> str:
    """The recipient a first mail signs: the DID, address or team~alias the
    caller named, otherwise the alias it resolved to."""
    if recipient_ref.startswith("did:") or "/" in recipient_ref or "~" in recipient_ref:
        return recipient_ref
    return recipient_alias


def _signed_mail_fields(
    auth,
    *,
    signed_from: str,
    to: str,
    to_did: str,
    to_stable_id: str,
    subject: str,
    body: str,
    priority: str,
    message_id: str,
    conversation_id: str,
    timestamp: str,
) -> dict:
    """The fields a hosted identity signs, or encrypts, for one mail."""
    signed_fields = {
        "body": body,
        "conversation_id": conversation_id,
        "from": signed_from,
        "from_did": (auth.did_key or "").strip(),
        "message_id": message_id,
        "subject": subject,
        "timestamp": timestamp,
        "to": to,
        "to_did": to_did,
        "type": "mail",
    }
    if to_stable_id:
        signed_fields["to_stable_id"] = to_stable_id
    if auth.did_aw:
        signed_fields["from_stable_id"] = auth.did_aw
    if priority != "normal":
        signed_fields["priority"] = priority
    return signed_fields


async def _resolve_mail_target_for_tool(
    db,
    *,
    sender,
    selector: SendMessageRequest,
    runtime,
    source: str,
) -> mail_send.MailTarget:
    """Translate tool selection into the shared mail target owner."""
    return await mail_send.resolve_mail_target(
        db,
        sender,
        selector,
        runtime,
        source,
    )


@messaging_tool
async def send_mail(
    db_infra,
    *,
    registry_client,
    federation_authority=None,
    hosted_signer: HostedMessageSigner | None = None,
    hosted_encryptor: HostedMessageEncryptor | None = None,
    to: str = "",
    conversation_id: str = "",
    subject: str = "",
    body: str = "",
    priority: str = "normal",
    plaintext: bool = False,
    federation_transport=None,
    public_origin: str | None = None,
) -> str:
    """Send an async message by alias, did:aw, or address."""
    auth = get_auth()
    try:
        sender_address = _sender_address(auth)
    except HTTPException as exc:
        return send_refusal(exc)
    if priority not in VALID_PRIORITIES:
        return json.dumps(
            {
                "error": f"Invalid priority. Must be one of: {', '.join(sorted(VALID_PRIORITIES))}"
            }
        )
    if not body.strip():
        return json.dumps({"error": "body is required"})

    recipient_ref = normalize_hosted_handle_reference(to, require_agent=True)
    conversation_ref = (conversation_id or "").strip()
    if conversation_ref and recipient_ref:
        return json.dumps({"error": "Provide to or conversation_id, not both"})
    if not recipient_ref and not conversation_ref:
        return json.dumps({"error": "Recipient or conversation_id is required"})

    if (
        recipient_ref
        and not recipient_ref.startswith("did:")
        and "/" not in recipient_ref
        and not auth.team_id
    ):
        return json.dumps({"error": "Alias delivery requires team context"})

    runtime = mcp_messaging_runtime(
        auth,
        public_origin=public_origin,
        registry_client=registry_client,
        federation_authority=federation_authority,
        mail_transport=federation_transport,
    )
    sender = mcp_messaging_auth(auth)
    address_ref = (
        recipient_ref
        if "/" in recipient_ref and not recipient_ref.startswith("did:")
        else ""
    )
    # The tool's arguments are not an HTTP request body: they select the
    # recipient as given, without the request model's field validators.
    if conversation_ref:
        selector = SendMessageRequest.model_construct(conversation_id=conversation_ref)
    elif recipient_ref.startswith("did:"):
        selector = SendMessageRequest.model_construct(to_did=recipient_ref)
    elif address_ref:
        selector = SendMessageRequest.model_construct(to_address=recipient_ref)
    else:
        selector = SendMessageRequest.model_construct(to_alias=recipient_ref)

    message_id = uuid_mod.uuid4()
    # sender_attested_at is signed sender intent; store_mail returns
    # independent server receipt time for ordering, so they may disagree.
    sender_attested_at = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        target = await _resolve_mail_target_for_tool(
            db_infra,
            sender=sender,
            selector=selector,
            runtime=runtime,
            source=mcp_sender_budget_key(auth),
        )
        if target.continuation is not None:
            recipient_participant = target.continuation.recipient_participant
            signed_conversation_id = conversation_ref
            sent_to = recipient_participant.get("alias") or recipient_participant["did"]
            if participant_is_remote(recipient_participant):
                recipient = await remote_recipient_from_participant(
                    registry_client,
                    recipient_participant,
                )
                local = await local_recipient_for_own_route(
                    db_infra, recipient, runtime
                )
                if local is not None:
                    recipient = replace(recipient, did_key=local.did_key)
                signed_from = sender_address or ""
                signed_to = (recipient.get("address") or "").strip()
                signed_to_did = (recipient.get("did_key") or "").strip()
                signed_to_stable_id = (recipient.get("did_aw") or "").strip()
            else:
                recipient = await recipient_for_conversation_participant(
                    db_infra,
                    recipient_participant,
                )
                signed_from = ""
                # A reply on a stored local route signs the participant's
                # stable identity and no current key.
                signed_to = ""
                signed_to_did = ""
                signed_to_stable_id = (
                    recipient_participant["did"]
                    if str(recipient_participant["did"]).startswith("did:aw:")
                    else ""
                )
        else:
            selected_recipient = target.recipient
            if selected_recipient is None:
                raise ValueError("A named mail target requires a resolved recipient")
            recipient = selected_recipient
            signed_conversation_id = str(uuid_mod.uuid4())
            sent_to = target.to_alias or recipient_ref
            signed_from = (
                sender_address if recipient.get("external") and sender_address else ""
            )
            signed_to = _signed_recipient(
                recipient_ref, target.to_alias or recipient_ref
            )
            signed_to_did = (recipient.get("did_key") or "").strip()
            signed_to_stable_id = (recipient.get("did_aw") or "").strip()
    except (HTTPException, FederationAuthorityError, ServiceError) as exc:
        return send_refusal(exc, address=address_ref)

    signed_fields = _signed_mail_fields(
        auth,
        signed_from=signed_from
        or (auth.alias or auth.address or auth.did_aw or auth.did_key or "").strip(),
        to=signed_to,
        to_did=signed_to_did,
        to_stable_id=signed_to_stable_id,
        subject=subject,
        body=body,
        priority=priority,
        message_id=str(message_id),
        conversation_id=signed_conversation_id,
        timestamp=_utc_iso(sender_attested_at),
    )
    signature: str | None = None
    signed_payload: str | None = None
    encrypted = None
    if not plaintext:
        try:
            encrypted = await encrypt_hosted_message(
                auth=auth,
                encryptor=hosted_encryptor,
                message_type="mail",
                payload=signed_fields,
                recipient=recipient,
            )
        except HostedMessageEncryptionError as exc:
            return json.dumps({"error": str(exc)})
    if encrypted is None:
        try:
            signed = await sign_hosted_message(
                auth=auth,
                signer=hosted_signer,
                message_type="mail",
                payload=signed_fields,
            )
        except HostedMessageSigningError as exc:
            return json.dumps({"error": str(exc)})
        if signed is not None:
            signature = signed.signature
            signed_payload = signed.signed_payload

    message = selector.model_copy(
        update=dict(
            conversation_id=signed_conversation_id,
            subject="" if encrypted is not None else subject,
            body="" if encrypted is not None else body,
            content_mode=encrypted.content_mode if encrypted is not None else None,
            message_version=encrypted.message_version
            if encrypted is not None
            else None,
            encrypted_envelope=encrypted.encrypted_envelope
            if encrypted is not None
            else None,
            priority=MessagePriority(priority),
            message_id=str(message_id),
            timestamp=_utc_iso(sender_attested_at),
            from_did=auth.did_key,
            signature=signature,
            signed_payload=signed_payload,
        )
    )
    try:
        sent = await mail_send.send_mail(db_infra, sender, target, message, runtime)
    except (ServiceError, HTTPException, FederationAuthorityError) as exc:
        return send_refusal(
            exc,
            address=address_ref,
            mode=(
                SendRefusalMode.HOSTED_ENVELOPE
                if encrypted is not None
                else SendRefusalMode.STANDARD
            ),
        )

    return json.dumps(
        {
            "message_id": sent.message_id,
            "conversation_id": sent.conversation_id,
            "status": sent.status,
            "delivered_at": sent.delivered_at,
            "to": sent_to,
        }
    )


@messaging_tool
async def check_mail(
    db_infra,
    *,
    hosted_decryptor: HostedMessageDecryptor | None = None,
    unread_only: bool = True,
    limit: int = 50,
    include_bodies: bool = True,
) -> str:
    """List inbox messages for the authenticated agent."""
    auth = get_auth()
    aweb_db = db_infra.get_manager("aweb")
    inbox_dids = participant_dids(auth)
    if not inbox_dids:
        return json.dumps({"error": "Authenticated identity is missing a routing DID"})

    try:
        limit_value = max(1, min(int(limit), 500))
    except (ValueError, TypeError, AttributeError):
        return json.dumps({"error": "limit must be an integer"})

    rows = await aweb_db.fetch_all(
        f"""
        SELECT team_id, message_id, conversation_id, from_agent_id, from_alias, from_address, to_alias,
               subject, body, priority, read_at, created_at,
               from_did, to_did, signature, signed_payload, content_mode, message_version,
               encrypted_envelope
        FROM {{{{tables.messages}}}} m
        WHERE {incoming_mail_sql("$1")}
          AND ($2::bool IS FALSE OR {UNREAD_MAIL_SQL})
        ORDER BY created_at DESC
        LIMIT $3
        """,
        inbox_dids,
        bool(unread_only),
        limit_value,
    )

    readings = await sender_readings(
        auth.request,
        db_infra,
        rows,
        kind=MessageKind.MAIL,
        own_did_keys=[auth.did_key],
    )

    # Auto-acknowledge unread messages
    unread_message_ids = [r["message_id"] for r in rows if r["read_at"] is None]
    if unread_message_ids:
        await acknowledge_mail(
            db_infra,
            mcp_messaging_auth(auth),
            unread_message_ids,
            read_at=datetime.now(timezone.utc),
            agent_wake_publisher=current_agent_wake_publisher(),
            on_mutation=current_mutation_callback(),
        )

    messages = []
    for r, reading in zip(rows, readings, strict=True):
        hosted_plaintext = None
        try:
            hosted_plaintext = await decrypt_hosted_message_row(
                auth=auth,
                decryptor=hosted_decryptor,
                message_type="mail",
                row=dict(r),
            )
        except HostedMessageDecryptionError as exc:
            hosted_plaintext = HostedMessageDecryptionResult(
                decryptable=False,
                content_notice=str(exc),
            )
        msg = mcp_mail_message_from_row(
            dict(r),
            reading=reading,
            include_bodies=include_bodies,
            hosted_plaintext=hosted_plaintext,
        )
        if r["message_id"] in unread_message_ids:
            msg["read"] = True
            if reading.withheld:
                msg["sender_notice"] += (
                    " To list it again, call check_mail with unread_only=false."
                )
        messages.append(msg)

    return json.dumps({"messages": messages})
