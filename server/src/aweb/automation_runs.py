"""The automations of a team and their runs, as its members' computers reported
them (docs/automation-runs.md). For display only."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal, get_args
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, Field, model_validator

from aweb.agent_state import LiveMachine
from aweb.routes.signed_requests import Closed

RUNS_KEPT = 50
# An automation that its computer no longer reports is kept this long after its
# last run.
GONE_KEPT = timedelta(days=90)

Line = Annotated[
    str,
    Field(
        min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f-\x9f\u2028\u2029]*$"
    ),
]
Name = Annotated[str, Field(pattern=r"^[a-z0-9-]{1,100}$")]
TeamID = Annotated[str, Field(max_length=300, pattern=r"^[^\s:/]+:[^\s:/]+$")]


def _known(words: Any) -> BeforeValidator:
    """A word that this service does not know is "other": the computer that said
    it may be newer."""
    return BeforeValidator(
        lambda said: (
            said if said in get_args(words) or not isinstance(said, str) else "other"
        )
    )


_Failure = Literal[
    "harness_missing",
    "not_signed_in",
    "repository_unreachable",
    "not_admitted",
    "wrong_owner",
    "unconfirmed",
    "other",
]
Failure = Annotated[_Failure, _known(_Failure)]
_Event = Literal[
    "opened", "reopened", "ready_for_review", "labeled", "synchronize", "other"
]
RepositoryEvent = Annotated[_Event, _known(_Event)]
Result = Literal["failed", "done", "stopped", "lost", "needs-you", "running"]


class ScheduleWhen(Closed):
    kind: Literal["schedule"]
    cron: Line
    tz: Line


class TriggerWhen(Closed):
    kind: Literal["trigger"]
    event: RepositoryEvent
    repositories: list[Line] = Field(max_length=50)


class Always(Closed):
    """A permanent agent that is kept on (framework/docs/schedules.md)."""

    kind: Literal["always"]


class Other(Closed):
    """What started it, or starts it, is of a kind that this service does not
    know."""

    kind: Literal["other"]


def _known_kind(said: Any) -> Any:
    if isinstance(said, Mapping) and said.get("kind") not in (
        "schedule",
        "trigger",
        "always",
    ):
        return {"kind": "other"}
    return said


When = Annotated[
    ScheduleWhen | TriggerWhen | Always | Other,
    Field(discriminator="kind"),
    BeforeValidator(_known_kind),
]


class ReportedAutomation(Closed):
    team: TeamID
    name: Name
    commit: Line
    when: When
    soul: Line
    soul_description: Line | None
    harness: Line | None
    owner: Line


class ScheduleCause(Closed):
    kind: Literal["schedule"]
    at: str = Field(max_length=40)


class TriggerCause(Closed):
    kind: Literal["trigger"]
    event: RepositoryEvent
    subject: Line | None
    url: (
        Annotated[
            str,
            Field(max_length=2048, pattern=r"^https://[^\s\x00-\x1f\x7f-\x9f]+$"),
        ]
        | None
    )


Cause = Annotated[
    ScheduleCause | TriggerCause | Always | Other,
    Field(discriminator="kind"),
    BeforeValidator(_known_kind),
]


class ReportedRun(Closed):
    id: str = Field(pattern=r"^[0-9a-f]{24}$")
    team: TeamID
    automation: Name
    agent: Annotated[str, Field(pattern="^did:key:", max_length=256)] | None = None
    grant: str | None = None
    failure: Failure | None = None
    started_at: str = Field(max_length=40)
    cause: Cause

    @model_validator(mode="after")
    def _is_an_agents_or_failed(self):
        if [self.agent, self.grant, self.failure].count(None) != 2:
            raise ValueError("a run names an agent, a grant or a failure")
        if self.grant is not None and str(UUID(self.grant)) != self.grant:
            raise ValueError("a grant is named by its ID")
        return self

    @property
    def subject(self) -> str | None:
        return self.agent or self.grant


class RunAgent(BaseModel):
    agent_id: str
    did_key: str
    alias: str


class RunView(BaseModel):
    id: str
    result: Result
    failure: Failure | None = None
    cause: Cause
    started_at: datetime
    ended_at: datetime | None = None
    agent: RunAgent | None = None
    agent_retired: bool = False


class AutomationView(BaseModel):
    team: str
    name: str
    on: bool
    when: When
    soul: str
    soul_description: str | None
    harness: str | None
    commit: str
    # owner is the report's word; person is whom the service has verified.
    owner: str
    person: str
    machine: LiveMachine
    # None beyond the runs that are kept.
    run_count: int | None
    last_run: RunView | None


async def keep_automations(
    tx,
    *,
    machine_id: str,
    person: str,
    now: datetime,
    reported: Sequence[ReportedAutomation],
    whole: Collection[tuple[str, str]] | None,
) -> set[str]:
    """Keep what the computer reported; whole is the team and name of all that
    it has, when it said all. The teams for which something changed."""
    rows = await tx.fetch_all(
        """
        INSERT INTO {{tables.automations}} AS a
            (machine_id, team_id, name, person_id, definition, reported_at)
        SELECT $1, team_id, name, $2, definition, $3
        FROM unnest($4::text[], $5::text[], $6::jsonb[]) AS said(team_id, name, definition)
        ON CONFLICT (machine_id, team_id, name) DO UPDATE
        SET person_id = EXCLUDED.person_id, definition = EXCLUDED.definition,
            reported_at = EXCLUDED.reported_at, gone_at = NULL
        WHERE (a.person_id, a.definition, a.gone_at)
              IS DISTINCT FROM (EXCLUDED.person_id, EXCLUDED.definition, NULL)
        RETURNING team_id
        """,
        machine_id,
        person,
        now,
        [one.team for one in reported],
        [one.name for one in reported],
        [json.dumps(one.model_dump(exclude={"team", "name"})) for one in reported],
    )
    if whole is not None:
        rows += await tx.fetch_all(
            """
            UPDATE {{tables.automations}} SET gone_at = $2
            WHERE machine_id = $1 AND gone_at IS NULL
              AND (team_id, name) NOT IN (
                  SELECT * FROM unnest($3::text[], $4::text[]))
            RETURNING team_id
            """,
            machine_id,
            now,
            [team for team, _ in whole],
            [name for _, name in whole],
        )
    return {row["team_id"] for row in rows}


async def keep_reported(
    tx,
    *,
    machine_id: str,
    reported: Mapping[str, bool],
    whole: Collection[str] | None,
) -> set[str]:
    """Whether the computer tells each team of its automations; whole is all the
    teams that it named, when it said all. The teams for which that changed."""
    rows = await tx.fetch_all(
        """
        INSERT INTO {{tables.automation_reports}} AS a (machine_id, team_id, reported)
        SELECT $1, team_id, reported
        FROM unnest($2::text[], $3::boolean[]) AS said(team_id, reported)
        ON CONFLICT (machine_id, team_id) DO UPDATE SET reported = EXCLUDED.reported
        WHERE a.reported <> EXCLUDED.reported
        RETURNING team_id
        """,
        machine_id,
        list(reported),
        list(reported.values()),
    )
    if whole is not None:
        rows += await tx.fetch_all(
            """
            DELETE FROM {{tables.automation_reports}}
            WHERE machine_id = $1 AND team_id <> ALL($2::text[])
            RETURNING team_id
            """,
            machine_id,
            list(whole),
        )
    return {row["team_id"] for row in rows}


async def automations_reported(db, team_id: str) -> tuple[bool | None, bool]:
    """Whether any computer tells the team of its automations: False when those
    that say anything of it say no, None when none does; and whether another
    says no beside one that does."""
    row = await db.fetch_one(
        """
        SELECT bool_or(reported) AS reported,
               COALESCE(bool_or(reported) AND NOT bool_and(reported), false) AS incomplete
        FROM {{tables.automation_reports}} WHERE team_id = $1
        """,
        team_id,
    )
    return row["reported"], row["incomplete"]


async def reporting_teams(db, machine_id: str) -> set[str]:
    """The teams that the computer has told of its automations, or that it does
    not tell of them."""
    rows = await db.fetch_all(
        """
        SELECT team_id FROM {{tables.automations}} WHERE machine_id = $1
        UNION
        SELECT team_id FROM {{tables.automation_reports}} WHERE machine_id = $1
        """,
        machine_id,
    )
    return {row["team_id"] for row in rows}


async def keep_membership(
    tx, *, machine_id: str, member_of: Mapping[str, bool], now: datetime
) -> set[str]:
    """Whether the computer's person is a member of each team: its automations
    are off where they are not, and their runs stay. The teams that changed."""
    rows = await tx.fetch_all(
        """
        UPDATE {{tables.automations}} a
        SET left_at = CASE WHEN said.member THEN NULL ELSE $4::timestamptz END
        FROM unnest($2::text[], $3::boolean[]) AS said(team_id, member)
        WHERE a.machine_id = $1 AND a.team_id = said.team_id
          AND (a.left_at IS NULL) <> said.member
        RETURNING a.team_id
        """,
        machine_id,
        list(member_of),
        list(member_of.values()),
        now,
    )
    rows += await tx.fetch_all(
        """
        DELETE FROM {{tables.automation_reports}}
        WHERE machine_id = $1 AND team_id = ANY($2::text[])
        RETURNING team_id
        """,
        machine_id,
        [team for team, member in member_of.items() if not member],
    )
    return {row["team_id"] for row in rows}


async def keep_runs(
    tx,
    *,
    machine_id: str,
    reported: Sequence[ReportedRun],
    started: Mapping[str, datetime],
    agent_ids: Mapping[tuple[str, str], str],
) -> tuple[set[str], set[str]]:
    """Keep the runs of automations that the computer has reported, the last of
    each; the teams for which something changed, and the IDs of the runs whose
    automation is not known."""
    known = {
        (row["team_id"], row["name"])
        for row in await tx.fetch_all(
            "SELECT team_id, name FROM {{tables.automations}} WHERE machine_id = $1",
            machine_id,
        )
    }
    runs = [run for run in reported if (run.team, run.automation) in known]
    unknown = {run.id for run in reported if (run.team, run.automation) not in known}
    if not runs:
        return set(), unknown
    rows = await tx.fetch_all(
        """
        INSERT INTO {{tables.automation_runs}} AS r
            (machine_id, team_id, automation, run_id, subject, agent_id, failure,
             cause, started_at, state, state_at)
        SELECT $1, said.team_id, said.automation, said.run_id, said.subject,
               said.agent_id, said.failure, said.cause, said.started_at,
               s.state, s.state_at
        FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::uuid[],
                    $7::text[], $8::jsonb[], $9::timestamptz[])
             AS said(team_id, automation, run_id, subject, agent_id, failure, cause,
                     started_at)
        LEFT JOIN {{tables.agent_states}} s
            ON s.subject = said.subject AND s.machine_id = $1
        ON CONFLICT (machine_id, team_id, automation, run_id) DO UPDATE
        SET subject = EXCLUDED.subject, agent_id = EXCLUDED.agent_id,
            failure = EXCLUDED.failure, state = EXCLUDED.state,
            state_at = EXCLUDED.state_at, agent_gone_at = NULL
        WHERE (r.subject, r.failure) IS DISTINCT FROM (EXCLUDED.subject, EXCLUDED.failure)
          -- A run that had an agent is no start that failed.
          AND (r.subject IS NULL OR EXCLUDED.subject IS NOT NULL)
        RETURNING r.team_id, r.automation, r.started_at, r.xmax = 0 AS is_new
        """,
        machine_id,
        [run.team for run in runs],
        [run.automation for run in runs],
        [run.id for run in runs],
        [run.subject for run in runs],
        [agent_ids.get((run.subject or "", run.team)) for run in runs],
        [run.failure for run in runs],
        [json.dumps(run.cause.model_dump()) for run in runs],
        [started[run.id] for run in runs],
    )
    new = [row for row in rows if row["is_new"]]
    if new:
        await tx.execute(
            """
            UPDATE {{tables.automations}} a
            SET runs_total = a.runs_total + new.runs,
                last_run_at = GREATEST(a.last_run_at, new.last)
            FROM (SELECT team_id, name, count(*)::int AS runs, max(started_at) AS last
                  FROM unnest($2::text[], $3::text[], $4::timestamptz[])
                       AS one(team_id, name, started_at)
                  GROUP BY team_id, name) new
            WHERE a.machine_id = $1 AND a.team_id = new.team_id AND a.name = new.name
            """,
            machine_id,
            [row["team_id"] for row in new],
            [row["automation"] for row in new],
            [row["started_at"] for row in new],
        )
        for team_id, name in {(row["team_id"], row["automation"]) for row in new}:
            await tx.execute(
                """
                DELETE FROM {{tables.automation_runs}}
                WHERE machine_id = $1 AND team_id = $2 AND automation = $3
                  AND run_id IN (
                      SELECT run_id FROM {{tables.automation_runs}}
                      WHERE machine_id = $1 AND team_id = $2 AND automation = $3
                      ORDER BY started_at DESC, run_id OFFSET $4)
                """,
                machine_id,
                team_id,
                name,
                RUNS_KEPT,
            )
    return {row["team_id"] for row in rows}, unknown


async def follow_agents(
    tx,
    *,
    machine_id: str,
    changed: Collection[str],
    there: Collection[str] | None,
    now: datetime,
) -> set[str]:
    """Carry what the computer said of its agents over to their runs: a run
    keeps it when the agent is gone. there is all the agents that the computer
    has, when it said all. The teams whose runs it changed."""
    rows = await tx.fetch_all(
        """
        UPDATE {{tables.automation_runs}} r
        SET state = s.state, state_at = s.state_at, agent_gone_at = NULL
        FROM {{tables.agent_states}} s
        WHERE s.subject = ANY($2::text[]) AND r.subject = s.subject
          AND r.machine_id = $1
        RETURNING r.team_id
        """,
        machine_id,
        list(changed),
    )
    if there is not None:
        rows += await tx.fetch_all(
            """
            UPDATE {{tables.automation_runs}} SET agent_gone_at = $3
            WHERE machine_id = $1 AND subject <> ALL($2::text[])
              AND agent_gone_at IS NULL
            RETURNING team_id
            """,
            machine_id,
            list(there),
            now,
        )
    return {row["team_id"] for row in rows}


async def forget_gone(db, now: datetime, at_once: int) -> int:
    """Delete automations that nobody reports any more, with their runs, 90 days
    after the last of them; how many."""
    rows = await db.fetch_all(
        """
        DELETE FROM {{tables.automations}} WHERE (machine_id, team_id, name) IN (
            SELECT a.machine_id, a.team_id, a.name FROM {{tables.automations}} a
            LEFT JOIN {{tables.machines}} m ON m.machine_id = a.machine_id
            WHERE COALESCE(a.last_run_at, a.reported_at) < $1
              AND (a.gone_at < $1 OR a.left_at < $1 OR m.machine_id IS NULL)
            LIMIT $2 FOR UPDATE OF a SKIP LOCKED)
        RETURNING name
        """,
        now - GONE_KEPT,
        at_once,
    )
    return len(rows)


def _ended(row) -> tuple[Result, datetime | None]:
    """How the run of row ended, and when: the first that applies in
    docs/automation-runs.md, "How a run ended", without its thread."""
    if row["failure"] is not None:
        return "failed", row["started_at"]
    if row["next_at"] is not None:
        # The same session was told its next work: what is said of the agent
        # since is not of this run.
        return "stopped", row["next_at"]
    state, at = row["state"], row["state_at"]
    if state in ("failed", "lost", "stopped"):
        return state, at
    if gone := [row[one] for one in ("agent_gone_at", "retired_at") if row[one]]:
        return "stopped", max(min(gone), row["started_at"])
    if row["machine_forgotten"]:
        return "stopped", at or row["started_at"]
    return "running", None


def _run(row) -> RunView:
    result, ended_at = _ended(row)
    return RunView(
        id=row["run_id"],
        result=result,
        failure=row["failure"],
        cause=json.loads(row["cause"]),
        started_at=row["started_at"],
        ended_at=ended_at,
        agent=row["did_key"]
        and RunAgent(
            agent_id=str(row["agent_id"]), did_key=row["did_key"], alias=row["alias"]
        ),
        agent_retired=row["agent_id"] is not None
        and (row["did_key"] is None or row["retired_at"] is not None),
    )


_RUN_COLUMNS = """
    r.run_id, r.failure, r.cause, r.started_at, r.state, r.state_at,
    r.agent_gone_at, r.agent_id, g.did_key, g.alias,
    g.deleted_at AS retired_at,
    (SELECT min(next.started_at) FROM {{tables.automation_runs}} next
     WHERE next.subject = r.subject AND next.machine_id = r.machine_id
       AND (next.started_at, next.run_id) > (r.started_at, r.run_id)) AS next_at
"""


async def team_automations(db, team_id: str) -> list[AutomationView]:
    rows = await db.fetch_all(
        f"""
        SELECT a.*, m.heard_at, m.machine_id IS NULL AS machine_forgotten,
               m.heard_at + 2 * m.next_within * interval '1 second' < now() AS silent,
               {_RUN_COLUMNS}
        FROM {{{{tables.automations}}}} a
        LEFT JOIN {{{{tables.machines}}}} m ON m.machine_id = a.machine_id
        LEFT JOIN LATERAL (
            SELECT * FROM {{{{tables.automation_runs}}}} last
            WHERE last.machine_id = a.machine_id AND last.team_id = a.team_id
              AND last.automation = a.name
            ORDER BY last.started_at DESC, last.run_id LIMIT 1) r ON true
        LEFT JOIN {{{{tables.agents}}}} g ON g.agent_id = r.agent_id
        WHERE a.team_id = $1
        ORDER BY a.name, a.machine_id
        """,
        team_id,
    )
    return [
        AutomationView(
            **json.loads(row["definition"]),
            team=row["team_id"],
            name=row["name"],
            person=row["person_id"],
            on=row["gone_at"] is None
            and row["left_at"] is None
            and not row["machine_forgotten"],
            machine=LiveMachine(
                id=row["machine_id"],
                offline_since=row["heard_at"] if row["silent"] else None,
            ),
            run_count=row["runs_total"] if row["runs_total"] <= RUNS_KEPT else None,
            last_run=_run(row) if row["run_id"] else None,
        )
        for row in rows
    ]


async def automation_runs(
    db, team_id: str, machine_id: str, name: str
) -> list[RunView]:
    """The runs that are kept of one automation, newest first."""
    rows = await db.fetch_all(
        f"""
        SELECT {_RUN_COLUMNS}, NOT EXISTS (
                   SELECT 1 FROM {{{{tables.machines}}}} m
                   WHERE m.machine_id = r.machine_id) AS machine_forgotten
        FROM {{{{tables.automation_runs}}}} r
        LEFT JOIN {{{{tables.agents}}}} g ON g.agent_id = r.agent_id
        WHERE r.team_id = $1 AND r.machine_id = $2 AND r.automation = $3
        ORDER BY r.started_at DESC, r.run_id
        """,
        team_id,
        machine_id,
        name,
    )
    return [_run(row) for row in rows]
