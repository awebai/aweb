"""A person's own agents, in every team this server serves (aweb-aemf).

A team certificate does not say whose an agent is, so a person who loses a
computer could not find what ran on it. The server saw the chain each agent
showed when it connected, and its member row keeps the person that verified
chain names and the computer it came through (aweb.answering_person).

This is what those chains showed, not authority: whoever removes an agent
decides on its current evidence. An agent that never showed a chain is not
here, and neither is one that never connected.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from uuid import UUID

OWN_AGENTS_PAGE_MAX = 200


async def own_agents(
    db,
    *,
    person_did_aw: str,
    after: UUID | None = None,
    limit: int = OWN_AGENTS_PAGE_MAX,
) -> tuple[list[Mapping[str, Any]], bool]:
    """One page of ``person_did_aw``'s members, by agent_id, and whether more follow.

    The caller has proved that the reader is that person. A member stays here
    however long it is silent, until its team no longer has it.
    """
    rows = await db.fetch_all(
        """
        SELECT a.agent_id, a.team_id, a.alias, a.did_key, a.did_aw,
               a.certificate_id, a.answers_to_machine_id, w.hostname, w.last_seen_at,
               ARRAY(
                   SELECT DISTINCT g.machine_id
                   FROM {{tables.identity_session_grants}} g
                   WHERE g.team_id = a.team_id AND g.subject_agent_id = a.agent_id
                     AND g.machine_id IS NOT NULL
                   ORDER BY g.machine_id
               ) AS ran_on
        FROM {{tables.agents}} a
        LEFT JOIN LATERAL (
            SELECT hostname, last_seen_at FROM {{tables.workspaces}}
            WHERE agent_id = a.agent_id AND deleted_at IS NULL
            ORDER BY last_seen_at DESC NULLS LAST, created_at DESC, workspace_id
            LIMIT 1
        ) w ON TRUE
        WHERE a.answers_to_did_aw = $1
          AND a.deleted_at IS NULL
          AND ($2::uuid IS NULL OR a.agent_id > $2)
        ORDER BY a.agent_id
        LIMIT $3
        """,
        person_did_aw,
        after,
        limit + 1,
    )
    return rows[:limit], len(rows) > limit
