"""The team a mail thread was started in, for one of its participants."""

from __future__ import annotations

from collections.abc import Iterable

from fastapi import Request

from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql
from aweb.messaging.sender_membership import SenderMembershipState, sender_memberships


async def current_teams(
    request: Request | None, db, did: str, team_ids: Iterable[str]
) -> dict[str, bool]:
    """Whether ``did`` is a current member of each of ``team_ids``.

    A team whose answer cannot be read now is left out: it is neither.
    """
    teams = sorted(set(team_ids))
    if not teams:
        return {}
    stable_did = verified_identity_field_sql(
        IdentityProjectionField.STABLE_DID, agent="a"
    )
    rows = await db.get_manager("aweb").fetch_all(
        f"""
        SELECT a.agent_id AS from_agent_id, a.team_id
        FROM {{{{tables.agents}}}} a
        WHERE a.team_id = ANY($1::text[]) AND a.deleted_at IS NULL
          AND (a.did_key = $2 OR (a.did_aw = $2 AND {stable_did} = $2))
        """,
        teams,
        did,
    )
    states: dict[str, set[SenderMembershipState]] = {team: set() for team in teams}
    for (team, _), member in (await sender_memberships(request, db, rows)).items():
        states[team].add(member.state)
    return {
        team: SenderMembershipState.ACTIVE in seen
        for team, seen in states.items()
        if SenderMembershipState.ACTIVE in seen
        or SenderMembershipState.UNKNOWN not in seen
    }
