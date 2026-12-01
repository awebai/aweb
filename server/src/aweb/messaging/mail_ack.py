"""Acknowledging mail: an identity marks mail it received read."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import Request

from aweb.agent_wake import AgentWakePublisher, agent_wake_scope, record_did_wakes
from aweb.event_types import MutationEventType
from aweb.hooks import MutationCallback, fire_mutation_callback
from aweb.identity_auth_deps import MessagingAuth, participant_dids
from aweb.message_events import MessageAcknowledgedContext
from aweb.messaging.mail_attribution import exact_incoming_mail_sql
from aweb.team_auth_deps import recheck_request_standing


async def acknowledge_mail(
    db,
    auth: MessagingAuth,
    message_ids: list[UUID],
    *,
    read_at: datetime,
    agent_wake_publisher: AgentWakePublisher | None,
    on_mutation: MutationCallback | None,
    request: Request | None,
) -> list[UUID]:
    """Mark read the unread mail among ``message_ids`` that ``auth`` received.

    Wakes the reader's streams and fires ``message.acknowledged`` once for each
    message it marked, and returns those messages' ids. Mail that is already
    read, or that ``auth`` did not receive, is left as it is. ``request``
    carries an ordinary reader's standing receipt, re-decided after the
    UPDATE's row locks, before commit.
    """
    inbox_dids = participant_dids(auth)
    with agent_wake_scope(agent_wake_publisher):
        async with db.get_manager("aweb").transaction() as tx:
            acknowledged = await tx.fetch_all(
                f"""
                UPDATE {{{{tables.messages}}}} m
                SET read_at = $1
                WHERE {exact_incoming_mail_sql("$2")}
                  AND message_id = ANY($3::uuid[])
                  AND read_at IS NULL
                RETURNING message_id, from_alias, subject, content_mode
                """,
                read_at,
                inbox_dids,
                message_ids,
            )
            await recheck_request_standing(
                request, tx, agent_id=UUID(auth.agent_id) if auth.agent_id else None
            )
        if acknowledged:
            record_did_wakes(inbox_dids, "mail")
    for row in acknowledged:
        await fire_mutation_callback(
            on_mutation,
            MutationEventType.MAIL_ACKNOWLEDGED.value,
            MessageAcknowledgedContext(
                team_id=auth.team_id,
                agent_id=auth.agent_id,
                alias=auth.alias,
                message_id=str(row["message_id"]),
                from_alias=row["from_alias"],
                subject=row["subject"] or "",
                content_mode=row["content_mode"],
            ).to_context(),
        )
    return [row["message_id"] for row in acknowledged]
