from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from aweb.messaging.recipient_lookup import (
    get_agent_by_id as get_agent_by_id,
    resolve_agent_by_did as resolve_agent_by_did,
)


from datetime import datetime
from aweb.member_team_key import (
    MemberProjection,
    MemberReadLock,
    member_projection_columns_sql,
)
from aweb.messaging.recipient import Recipient
from aweb.messaging.refusals import before_a_message_is_stored

from aweb.messaging.delivery_policy import (
    DeliveryAttempt,
    DeliverySender,
    authorize_delivery,
)
from aweb.service_errors import (
    NotFoundError,
)


def utc_iso(dt: datetime) -> str:
    """Format a datetime as ISO 8601, UTC, second precision with Z suffix."""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


async def policy_rows_for_participant(
    db, participant: dict, *, read_lock: MemberReadLock = MemberReadLock.NONE
) -> list[Recipient]:
    """Policy evidence for an existing participant, never new routing authority."""
    did = str(participant.get("did") or "").strip()
    if not did:
        return []
    if not isinstance(read_lock, MemberReadLock):
        raise TypeError("Policy reads require a named MemberReadLock")
    lock_sql = " FOR SHARE OF a" if read_lock is MemberReadLock.SHARE else ""
    rows = await db.get_manager("aweb").fetch_all(
        "SELECT "
        + member_projection_columns_sql("a")
        + """
        FROM {{tables.agents}} a WHERE a.deleted_at IS NULL
          AND (a.did_key=$1 OR a.did_aw=$1)
        ORDER BY a.agent_id
        """
        + lock_sql,
        did,
    )
    # All raw-claim matches must pass policy; none selects a recipient or route.
    return [
        Recipient.from_member_projection(MemberProjection.from_row(row)) for row in rows
    ]


async def policy_rows_for_participants(
    db, dids: Sequence[str], *, read_lock: MemberReadLock = MemberReadLock.NONE
) -> dict[str, list[Recipient]]:
    """policy_rows_for_participant for several participants in one statement.

    Each DID maps to the rows policy_rows_for_participant would return for
    it, in the same agent_id order. Locked rows are taken in agent_id order,
    one fixed order across every DID (aweb-aegq.4.23).
    """
    wanted = [did for did in dict.fromkeys(str(d or "").strip() for d in dids) if did]
    if not isinstance(read_lock, MemberReadLock):
        raise TypeError("Policy reads require a named MemberReadLock")
    if not wanted:
        return {}
    lock_sql = " FOR SHARE OF a" if read_lock is MemberReadLock.SHARE else ""
    rows = await db.get_manager("aweb").fetch_all(
        "SELECT "
        + member_projection_columns_sql("a")
        + """
        FROM {{tables.agents}} a WHERE a.deleted_at IS NULL
          AND (a.did_key = ANY($1::text[]) OR a.did_aw = ANY($1::text[]))
        ORDER BY a.agent_id
        """
        + lock_sql,
        wanted,
    )
    policies: dict[str, list[Recipient]] = {did: [] for did in wanted}
    for row in rows:
        recipient = None
        for did in {row["did_key"], row["did_aw"]} & policies.keys():
            recipient = recipient or Recipient.from_member_projection(
                MemberProjection.from_row(row)
            )
            policies[did].append(recipient)
    return policies


async def authorize_message_delivery(
    db,
    *,
    recipient_agent: Mapping[str, Any],
    sender_did: str,
    sender_address: str | None,
    sender_verified_dids: list[str] | tuple[str, ...] | None = None,
    stored_route_continuation: bool = False,
    registry_client,
    domain_authority=None,
    inbound_modes: Mapping[str, str | Exception] | None = None,
) -> None:
    """Compatibility entry; current memberships come only from the shared owner."""
    with before_a_message_is_stored():
        await authorize_delivery(
            db,
            recipient=recipient_agent,
            registry_client=registry_client,
            domain_authority=domain_authority,
            inbound_modes=inbound_modes,
            sender=DeliverySender(
                did=sender_did,
                address=sender_address,
                verified_dids=tuple(sender_verified_dids or ()),
            ),
            attempt=DeliveryAttempt.STORED_ROUTE
            if stored_route_continuation
            else DeliveryAttempt.FIRST_CONTACT,
        )


async def admit_message_delivery(
    db,
    *,
    recipient: Mapping[str, Any],
    recipient_did: str,
    to_agent_id: str | None,
    sender_did: str,
    sender_address: str | None,
    sender_verified_dids,
    stored_route_continuation: bool,
    registry_client,
    domain_authority=None,
) -> None:
    """The recipient's delivery policy for this sender; raises when it refuses."""
    if recipient.get("external") and not (
        stored_route_continuation and not recipient.get("delivery_origin")
    ):
        return
    policies: Sequence[Mapping[str, Any]] = [recipient]
    if stored_route_continuation:
        policies = await policy_rows_for_participant(
            db,
            {
                "agent_id": to_agent_id or recipient.get("agent_id"),
                "did": recipient_did,
            },
        )
        if not policies:
            # Mail has one recipient; absence is not a policy denial and
            # must not create a local delivery to a retired projection.
            raise NotFoundError("Recipient agent not found")
    for policy_recipient in policies:
        await authorize_message_delivery(
            db,
            recipient_agent=policy_recipient,
            registry_client=registry_client,
            domain_authority=domain_authority,
            sender_did=sender_did,
            sender_address=sender_address,
            sender_verified_dids=sender_verified_dids,
            stored_route_continuation=stored_route_continuation,
        )
