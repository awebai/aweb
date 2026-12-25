"""Messaging-only selected-team human selectors; discovery grants no authority.

The agent roster remains agent-only. A human alias names the existing per-team
actor, never a newly invented global address or membership in another team.
"""

from __future__ import annotations

from aweb.human_kind import human_predicate_sql, is_verified_human
from aweb.member_team_key import (
    current_member_projections,
    members_in_standing,
    messaging_identity_projection,
)
from aweb.messaging.refusals import RecipientLeftTeam


async def messaging_participants_by_aliases(
    db,
    *,
    team_id: str,
    aliases: list[str],
    selected_team_id: str | None,
    registry_client,
) -> list[dict]:
    """The current members that hold these names in the team.

    A name that a member held who is no longer in the team is refused
    (RecipientLeftTeam); one that nobody held is left out. The members'
    standing is one read of the team's cached lists, for any number of names,
    and a list that cannot be read is a 503, never a delivery.
    """
    if not aliases:
        return []
    rows = []
    for projection in await current_member_projections(
        db, team_id=team_id, aliases=aliases
    ):
        row = messaging_identity_projection(projection)
        if is_verified_human(row) and (
            team_id != selected_team_id or not row.get("did_key")
        ):
            continue
        rows.append(row)
    current = await members_in_standing(registry_client, team_id, rows)
    held = {str(row["alias"]) for row in current}
    if missing := [alias for alias in dict.fromkeys(aliases) if alias not in held]:
        ended = await _names_of_former_members(
            db,
            team_id=team_id,
            aliases=missing,
            agents_only=team_id != selected_team_id,
        )
        if ended:
            raise RecipientLeftTeam(names=ended, team_id=team_id)
    return [dict(row) for row in current]


async def _names_of_former_members(
    db, *, team_id: str, aliases: list[str], agents_only: bool
) -> list[str]:
    """Which of these names, held by no current member, a member once held. A
    person of another team is not told of."""
    rows = await db.get_manager("aweb").fetch_all(
        f"""
        SELECT DISTINCT a.alias FROM {{{{tables.agents}}}} a
        WHERE a.team_id=$1 AND a.alias=ANY($2::text[])
          AND NOT ($3 AND {human_predicate_sql("a")})
        """,
        team_id,
        aliases,
        agents_only,
    )
    known = {row["alias"] for row in rows}
    return [alias for alias in aliases if alias in known]


async def messaging_participant_by_alias(
    db,
    *,
    team_id: str,
    alias: str,
    selected_team_id: str | None,
    registry_client,
) -> dict | None:
    rows = await messaging_participants_by_aliases(
        db,
        team_id=team_id,
        aliases=[alias],
        selected_team_id=selected_team_id,
        registry_client=registry_client,
    )
    # Database uniqueness normally enforces this; ambiguous data never picks a
    # "most recent" actor or crosses into another team.
    return rows[0] if len(rows) == 1 else None
