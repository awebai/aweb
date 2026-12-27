"""The state of an agent as its computer last said it (docs/agent-state.md).
For display only: nothing that admits, wakes or removes reads it."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, model_serializer

ReportedState = Literal["needs-you", "lost", "failed", "stopped", "working", "idle"]

# How long after its grant's end a computer may say how a run ended.
GRANT_ENDED_SECONDS = 15 * 60


class LastKnown(BaseModel):
    state: ReportedState
    state_at: datetime


class LiveMachine(BaseModel):
    id: str
    offline_since: datetime | None = None


class LiveState(BaseModel):
    state: ReportedState | Literal["unknown"] = "unknown"
    # False: nobody can read the state.
    state_read: bool = False
    state_at: datetime | None = None
    # Absent when nothing is known.
    last_known: LastKnown | None = None
    machine: LiveMachine | None = None

    @model_serializer(mode="wrap")
    def _without_nothing_known(self, handler):
        fields = handler(self)
        if self.last_known is None:
            del fields["last_known"]
        return fields


def _live(row) -> LiveState:
    state, state_at = row["state"], row["state_at"]
    if row["silent"]:
        return LiveState(
            state_read=True,
            last_known=state and LastKnown(state=state, state_at=state_at),
            machine=LiveMachine(id=row["machine_id"], offline_since=row["heard_at"]),
        )
    return LiveState(
        state=state or "unknown",
        state_read=state is not None,
        state_at=state_at,
        machine=LiveMachine(id=row["machine_id"]),
    )


async def live_states(db, team_id: str, members: Sequence) -> dict[str, LiveState]:
    """The state of each of the team's members that a computer reported, by
    agent_id, in one query. Of a permanent agent's runs the newest that lives
    counts, else the one that ended last, whether or not it has said anything;
    what a run did while it lived is no state of one that ended."""
    rows = await db.fetch_all(
        """
        SELECT DISTINCT ON (said.agent_id) said.*, m.heard_at,
               m.heard_at + 2 * m.next_within * interval '1 second' < now() AS silent
        FROM (
            SELECT member.agent_id, s.machine_id, s.state, s.state_at,
                   true AS lives, NULL::timestamptz AS since
            FROM unnest($1::uuid[], $2::text[]) AS member(agent_id, did_key)
            JOIN {{tables.agent_states}} s ON s.subject = member.did_key
            UNION ALL
            SELECT run.subject_agent_id, s.machine_id, s.state, s.state_at,
                   run.lives, run.since
            FROM (
                SELECT DISTINCT ON (subject_agent_id) *
                FROM (
                    SELECT grant_id, subject_agent_id, ended_at, ended_at > now() AS lives,
                           CASE WHEN ended_at > now() THEN issued_at ELSE ended_at END AS since
                    FROM {{tables.identity_session_grants}},
                         LATERAL (SELECT LEAST(expires_at, revoked_at) AS ended_at) ended
                    WHERE team_id = $3 AND subject_agent_id = ANY($1::uuid[])
                      AND machine_id IS NOT NULL
                ) named
                ORDER BY subject_agent_id, lives DESC, since DESC
            ) run
            JOIN {{tables.agent_states}} s ON s.subject = run.grant_id::text
            WHERE run.ended_at > now() - $4::int * interval '1 second'
               OR s.state IN ('lost', 'failed', 'stopped')
        ) said
        JOIN {{tables.machines}} m ON m.machine_id = said.machine_id
        ORDER BY said.agent_id, said.lives DESC, said.since DESC
        """,
        [member["agent_id"] for member in members],
        [member["did_key"] for member in members],
        team_id,
        GRANT_ENDED_SECONDS,
    )
    return {str(row["agent_id"]): _live(row) for row in rows}
