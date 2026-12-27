"""Delivery classification for the signed resolve and reopen mail forms."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from awid.signing import VerifyResult, canonical_json_bytes, verify_signature

from aweb.messaging.kinds import ContentMode

# Keep this separate from read_at: a state notice has no read receipt until
# someone explicitly acknowledges it, and is still visible in thread history.
# A quiet thread line (thread_lines.py) is no message either.
ACTIONABLE_MAIL_SQL = "m.thread_state_notice IS NOT TRUE AND m.thread_line_key IS NULL"
UNREAD_MAIL_SQL = (
    f"(m.read_at IS NULL AND {ACTIONABLE_MAIL_SQL} AND m.own_send IS NOT TRUE)"
)

_STATE_BODIES = {"Resolved.": "resolve", "Reopened.": "reopen"}
_MAIL_FIELDS = {
    "type",
    "message_id",
    "conversation_id",
    "from",
    "from_did",
    "from_stable_id",
    "to",
    "to_did",
    "to_stable_id",
    "subject",
    "body",
    "timestamp",
    "priority",
}


def _signed_notice(
    *,
    body: str,
    subject: str,
    content_mode: str,
    signature: str | None,
    signed_payload: str | None,
    message_id: UUID,
    conversation_id: UUID | None,
    from_did: str,
) -> dict[str, Any] | None:
    act = _STATE_BODIES.get(body)
    if not (
        act
        and content_mode == ContentMode.PLAINTEXT
        and signature
        and signed_payload
        and conversation_id
    ):
        return None
    try:
        fields = json.loads(signed_payload)
        if not isinstance(fields, dict) or fields.get("thread_act") != {"act": act}:
            return None
        if any(
            key not in _MAIL_FIELDS or not isinstance(value, str)
            for key, value in fields.items()
            if key != "thread_act"
        ):
            return None
        if canonical_json_bytes(fields) != signed_payload.encode("utf-8"):
            return None
    except (ValueError, RecursionError):
        return None
    if (
        fields.get("type") != "mail"
        or fields.get("message_id") != str(message_id)
        or fields.get("conversation_id") != str(conversation_id)
        or fields.get("subject") != subject
        or fields.get("body") != body
        or fields.get("priority", "normal") != "normal"
        or from_did != (fields.get("from_stable_id") or fields.get("from_did"))
    ):
        return None
    if (
        verify_signature(
            fields.get("from_did", ""), signed_payload.encode("utf-8"), signature
        )
        != VerifyResult.VERIFIED
    ):
        return None
    return fields


async def is_thread_state_notice(
    db,
    *,
    body: str,
    subject: str,
    content_mode: str,
    signature: str | None,
    signed_payload: str | None,
    message_id: UUID,
    conversation_id: UUID | None,
    from_did: str,
    to_did: str,
    historical: bool = False,
) -> bool:
    """Suppress only the control form on the admitted participant route.

    The CLI owns the state fold. This checks whether the mail carries user
    content, including a subject other than its generated reply subject.
    Historical globals also need retained evidence binding their signer to
    the admitted sender. If that evidence is gone, preserve ordinary mail.
    """
    fields = _signed_notice(
        body=body,
        subject=subject,
        content_mode=content_mode,
        signature=signature,
        signed_payload=signed_payload,
        message_id=message_id,
        conversation_id=conversation_id,
        from_did=from_did,
    )
    if fields is None:
        return False
    facts = await db.fetch_one(
        """
        SELECT first.message_id, first.subject, sender.current_did_key AS sender_key,
               recipient.current_did_key AS recipient_key
        FROM (
            SELECT message_id, subject FROM {{tables.messages}}
            WHERE conversation_id = $1
            ORDER BY created_at, message_id LIMIT 1
        ) first
        JOIN {{tables.conversation_participants}} sender
          ON sender.conversation_id = $1 AND sender.did = $2
        JOIN {{tables.conversation_participants}} recipient
          ON recipient.conversation_id = $1 AND recipient.did = $3
        """,
        conversation_id,
        from_did,
        to_did,
    )
    if not facts or facts["message_id"] == message_id or from_did == to_did:
        return False
    signer = fields["from_did"]
    if historical and signer not in (from_did, facts["sender_key"]):
        return False
    if fields.get("to_stable_id") and fields["to_stable_id"] != to_did:
        return False
    if (
        historical
        and fields.get("to_did")
        and fields["to_did"]
        not in (
            to_did,
            facts["recipient_key"],
        )
    ):
        return False
    original = facts["subject"].strip()
    reply_subject = (
        original
        if original[:3].lower() == "re:"
        else ("Re: " + original if original else "Re")
    )
    return subject == reply_subject
