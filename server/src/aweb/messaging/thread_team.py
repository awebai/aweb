"""The team a mail thread was started in, for one of its participants."""

from __future__ import annotations

from collections.abc import Iterable

from fastapi import Request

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
    rows = await db.get_manager("aweb").fetch_all(
        """
        SELECT agent_id AS from_agent_id, team_id
        FROM {{tables.agents}}
        WHERE team_id = ANY($1::text[]) AND deleted_at IS NULL
          AND (did_aw = $2 OR did_key = $2)
        """,
        teams,
        did,
    )
    states: dict[str, set[SenderMembershipState]] = {team: set() for team in teams}
    for (team, _), member in (await sender_memberships(request, db, rows)).items():
        if member.state is SenderMembershipState.ACTIVE and did not in (
            member.member_did_aw,
            member.member_did_key,
        ):
            # The row claims an ID that nobody verified for it.
            continue
        states[team].add(member.state)
    return {
        team: SenderMembershipState.ACTIVE in seen
        for team, seen in states.items()
        if SenderMembershipState.ACTIVE in seen
        or SenderMembershipState.UNKNOWN not in seen
    }
