"""Separate explicit client encryption from verified hosted managed encryption."""

from __future__ import annotations

from aweb.human_kind import is_verified_human
from aweb.identity_binding import verified_key_sql

import json
import logging
from collections.abc import Mapping, Sequence
from typing import Any
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from uuid import UUID

from awid.e2ee_keys import validate_encryption_key_assertion
from awid.federation_errors import FederationAuthorityError

if TYPE_CHECKING:
    from aweb.identity_auth_deps import MessagingAuth

logger = logging.getLogger(__name__)


async def _verified_key(
    db, *, agent_id, did, stable_id, key_id, invalid_reason, hosted_only=True
):
    """Whether the member's published key ``key_id`` is current and verifies;
    with ``hosted_only``, whether it is also declared ``hosted_custodial``."""
    if not agent_id:
        return False
    row = await db.get_manager("aweb").fetch_one(
        """SELECT assertion_canonical, assertion_signature
           FROM {{tables.agent_encryption_keys}}
           WHERE agent_id=$1 AND encryption_key_id=$2 AND revoked_at IS NULL""",
        UUID(str(agent_id)),
        key_id,
    )
    if row is None:
        return False
    try:
        assertion = json.loads(row["assertion_canonical"])
        if not isinstance(assertion, dict):
            return False
        if hosted_only and assertion.get("custody") != "hosted_custodial":
            return False
        assertion["signature"] = row["assertion_signature"]
        validate_encryption_key_assertion(
            assertion,
            current_did_key=did,
            stable_id=stable_id or None,
            now=datetime.now(timezone.utc),
        )
        if assertion["encryption_key_id"] != key_id:
            raise ValueError("stored assertion does not bind the targeted key")
    except (ValueError, TypeError) as exc:
        logger.warning(
            "Invalid encryption-key assertion for actor %s", agent_id, exc_info=True
        )
        raise FederationAuthorityError(invalid_reason) from exc
    return True


async def require_non_custodial_recipients(
    db,
    envelope: dict,
    recipients: Sequence[Mapping[str, Any]],
    *,
    sender: MessagingAuth,
    mail: bool = False,
) -> None:
    """Only a verified hosted sender key exempts managed encrypted-v2 sends.

    On mail (``mail=True``) a verified human recipient is not refused: mail
    with a person is encrypted whoever holds their key. That excuses the
    recipient's custody only: a sender whose own key is not published here is
    still refused. Chat keeps the refusal. An unverified human label exempts
    nothing.
    Missing/null custody remains a client send, never proof of managed custody.
    Remote recipients without an assertion in hand remain the sending client's
    responsibility; federation ingress and MCP managed paths do not call here.
    """
    sender_key = None
    wraps = envelope.get("key_wraps")
    if isinstance(wraps, list) and wraps:
        keys = [
            wrap.get("sender_encryption_key_id") if isinstance(wrap, dict) else None
            for wrap in wraps
        ]
        if (
            any(not isinstance(key, str) or not key for key in keys)
            or len(set(keys)) != 1
        ):
            raise FederationAuthorityError("federation_envelope_invalid")
        sender_ref = envelope.get("from")
        if (
            not isinstance(sender_ref, dict)
            or sender_ref.get("encryption_key_id") != keys[0]
        ):
            raise FederationAuthorityError("federation_envelope_invalid")
        sender_key = dict(
            agent_id=sender.agent_id,
            did=sender.did_key,
            stable_id=(sender.did_aw or "").strip(),
            key_id=keys[0],
            invalid_reason="federation_envelope_invalid",
        )
        if await _verified_key(db, **sender_key):
            return

    references = envelope.get("recipients")
    if not isinstance(references, list):
        return  # Malformed envelopes still go through the shared validator.
    for recipient in recipients:
        did = str(
            recipient.get("did_key") or recipient.get("current_did_key") or ""
        ).strip()
        reference = next(
            (
                item
                for item in references
                if isinstance(item, dict) and item.get("did") == did
            ),
            None,
        )
        if not reference:
            continue
        key_id = reference.get("encryption_key_id")
        if not isinstance(key_id, str) or not key_id:
            continue
        # Custody belongs to the delivered identity/key assertion. A thread's
        # optional actor projection cannot select it or suppress this check.
        stable_id = str(recipient.get("did_aw") or "").strip()
        rows = await db.get_manager("aweb").fetch_all(
            f"""SELECT agent_id, agent_type, did_key, human_verified_key
               FROM {{{{tables.agents}}}}
               WHERE deleted_at IS NULL AND did_key=$1
                 AND ($2::text='' OR (did_aw=$2 AND {verified_key_sql()}))
               ORDER BY agent_id""",
            did,
            stable_id,
        )
        for row in rows:
            # Mail with a person is encrypted in either custody: a wrap to a
            # held person's key is hosted managed encryption, disclosed by the
            # sender's client (e2e-messaging-contract.md, "Mail with a person").
            if (
                mail
                and sender_key is not None
                and is_verified_human(row)
                and await _verified_key(db, **sender_key, hosted_only=False)
            ):
                continue
            if await _verified_key(
                db,
                agent_id=row["agent_id"],
                did=did,
                stable_id=stable_id,
                key_id=key_id,
                invalid_reason="recipient_encryption_assertion_invalid_or_stale",
            ):
                raise FederationAuthorityError("recipient_custodial_no_e2ee")
