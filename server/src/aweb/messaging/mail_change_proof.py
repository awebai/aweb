"""Local proof of a passive, participant-scoped committed mail signal."""

from __future__ import annotations

import hashlib
import os
from uuid import UUID

from aweb.human_kind import human_predicate_sql
from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql


def enabled() -> bool:
    return os.environ.get("AWEB_DISPOSABLE_MAIL_CHANGES") == "1"


def channel_name(team_id: str, participant: str) -> str:
    scope = hashlib.sha256(f"{team_id}\0{participant}".encode()).hexdigest()
    return f"aweb_mail_{scope[:48]}"


async def attributed_people(
    aweb_db,
    message_id: UUID,
    *,
    team_id: str | None = None,
    did_aw: str | None = None,
    agent_id: UUID | None = None,
):
    """Use each side's recorded local actor, never the other side's team."""
    return await aweb_db.fetch_all(
        f"""
        SELECT DISTINCT m.conversation_id, a.team_id, p.did
        FROM {{{{tables.messages}}}} m
        JOIN {{{{tables.conversation_participants}}}} p ON p.conversation_id = m.conversation_id
        JOIN {{{{tables.agents}}}} a
          ON p.did = {verified_identity_field_sql(IdentityProjectionField.STABLE_DID, agent="a")}
         AND (
           (p.did = m.from_did AND a.agent_id = m.from_agent_id)
           OR (p.did = m.to_did AND a.agent_id = m.to_agent_id)
           OR (
               p.did = m.to_did AND m.to_agent_id IS NULL AND a.agent_id = p.agent_id
               AND p.transport_hint = 'local' AND p.delivery_origin IS NULL
           )
         )
        WHERE m.message_id = $1 AND m.team_id IS NOT NULL
          AND ($2::text IS NULL OR a.team_id = $2)
          AND ($3::text IS NULL OR p.did = $3)
          AND ($4::uuid IS NULL OR a.agent_id = $4)
          AND {human_predicate_sql("a")} AND a.deleted_at IS NULL
        """,
        message_id,
        team_id,
        did_aw,
        agent_id,
    )


async def notify(aweb_db, message_id: UUID) -> None:
    rows = await attributed_people(aweb_db, message_id)
    if rows:
        await aweb_db.execute(
            "SELECT pg_notify(channel, $2) FROM unnest($1::text[]) AS channel",
            [channel_name(row["team_id"], row["did"]) for row in rows],
            str(message_id),
        )
