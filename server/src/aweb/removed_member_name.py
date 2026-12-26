"""A removed member's name is reusable (aweb-aein.38).

docs/aweb-sot.md, the lifecycle section, "Removal": when the team's authority
revokes a member's certificate, the member is retired at the team's server, at
the latest when another key connects with its name. The name is then reusable
under a new agent ID, and nothing of the old member's mail, chats or tasks
passes to the new holder.

The team's revocation is the authority; this server applies it when the name
is contested. The holder's certificates are read live, before the connect's
transaction. Inside it the holder's row is locked and must be the one that
was read, and it is retired through the lifecycle cascade.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from uuid import UUID

from fastapi import HTTPException

from aweb.awid_error_handling import AWID_DEPENDENCY_ERRORS
from aweb.lifecycle import (
    LifecycleActor,
    LifecycleCascadeRequest,
    apply_lifecycle_cascade,
)
from aweb.lifecycle_agent import AgentDisposition
from aweb.team_scope import member_team_scope

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RemovedNameHolder:
    """A name's active row whose key the team has removed, as read before the lock."""

    agent_id: UUID
    did_key: str
    certificate_id: str | None


def _unavailable() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": "evidence_unavailable",
            "message": "Another member holds this name, and whether the team has "
            "removed it cannot be checked right now. Retry shortly.",
        },
        headers={"Retry-After": "5"},
    )


async def removed_name_holder(
    db, registry_client, *, team_id: str, alias: str, did_key: str, did_aw: str
) -> RemovedNameHolder | None:
    """The other key that holds ``alias`` in the team, when the team has removed it.

    A row of the same verified permanent ID is the connecting member's own,
    under a key it has replaced, and is no other holder.
    None when nobody else holds the name, and when its holder is not shown
    removed: a key with a certificate that is not revoked, or with none in
    the registry, or whose row records no certificate or one the registry
    does not list.
    The certificates are read live; a registry that cannot be read is 503.
    """
    row = await db.fetch_one(
        """
        SELECT agent_id, did_key, certificate_id FROM {{tables.agents}}
        WHERE team_id = $1 AND alias = $2 AND did_key <> $3 AND deleted_at IS NULL
          AND NOT ($4 <> '' AND did_aw IS NOT DISTINCT FROM $4)
        """,
        team_id,
        alias,
        did_key,
        did_aw,
    )
    if row is None:
        return None
    domain, name = member_team_scope(team_id)
    try:
        certificates = await registry_client.list_team_certificates_fresh(
            domain, name, active_only=False
        )
    except AWID_DEPENDENCY_ERRORS as exc:
        logger.warning(
            "The certificates of team %s could not be read to decide the name %r",
            team_id,
            alias,
            exc_info=True,
        )
        raise _unavailable() from exc
    theirs = [c for c in certificates if c.member_did_key == row["did_key"]]
    recorded = (row["certificate_id"] or "").strip()
    if (
        not theirs
        or any(c.revoked_at is None for c in theirs)
        or recorded not in {c.certificate_id for c in theirs}
    ):
        return None
    return RemovedNameHolder(row["agent_id"], row["did_key"], row["certificate_id"])


async def retire_removed_name_holder(
    tx, redis, holder: RemovedNameHolder, *, team_id: str, alias: str
) -> bool:
    """Retire ``holder`` in the connect's transaction, if its row is unchanged.

    A row that changed since it was read is left alone, and the name stays
    held.
    """
    locked = await tx.fetch_value(
        """
        SELECT agent_id FROM {{tables.agents}}
        WHERE agent_id = $1 AND team_id = $2 AND alias = $3 AND did_key = $4
          AND certificate_id IS NOT DISTINCT FROM $5 AND deleted_at IS NULL
        FOR UPDATE
        """,
        holder.agent_id,
        team_id,
        alias,
        holder.did_key,
        holder.certificate_id,
    )
    if locked is None:
        return False
    result = await apply_lifecycle_cascade(
        tx,
        redis,
        LifecycleCascadeRequest(
            operation="cleanup_agent_coordination_state",
            actor=LifecycleActor(
                actor_id=None, actor_type="system", authority="team_revocation"
            ),
            team_id=team_id,
            target_agent_id=str(holder.agent_id),
            workspace_scope="all_for_agent",
            agent_disposition=AgentDisposition.RETIRED,
        ),
        registry_client=None,
    )
    if result.errors:
        raise RuntimeError(
            "Retiring a removed member failed: "
            + ", ".join(error.code for error in result.errors)
        )
    logger.info(
        "Retired agent %s of team %s: its certificates are revoked and another "
        "key connects as %r",
        holder.agent_id,
        team_id,
        alias,
    )
    return True
