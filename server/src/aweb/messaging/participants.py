"""Messaging-only selected-team human selectors; discovery grants no authority.

The agent roster remains agent-only. A human alias names the existing per-team
actor, never a newly invented global address or membership in another team.
"""

from __future__ import annotations

from aweb.human_kind import is_verified_human
from aweb.member_team_key import (
    current_member_projections,
    members_in_standing,
    messaging_identity_projection,
)
from aweb.messaging.refusals import before_a_message_is_stored, refuse_removed_members


async def messaging_participants_by_aliases(
    db,
    *,
    team_id: str,
    aliases: list[str],
    selected_team_id: str | None,
    registry_client,
) -> list[dict]:
    """The current members that hold these names in the team.

    A name whose member the team has removed is refused (RecipientLeftTeam),
    when the caller's selected team is this one. One that no current member
    holds is left out: its last holder may still be in the team, and only have
    to reconnect. The members' standing is one read
    of the team's cached lists, for any number of names, and a list that
    cannot be read is a 503, never a delivery.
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
    with before_a_message_is_stored():
        current = await members_in_standing(registry_client, team_id, rows)
    if len(current) < len(rows):
        removed = {row["alias"] for row in rows} - {row["alias"] for row in current}
        refuse_removed_members(
            names=[alias for alias in aliases if alias in removed],
            team_id=team_id,
            caller_team_id=selected_team_id,
        )
    return [dict(row) for row in current]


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
