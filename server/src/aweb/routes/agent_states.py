"""A computer says what its agents do (docs/agent-state.md)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from awid.id_certificates import verify_id_chain
from awid.utc_timestamps import parse_zoned_timestamp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, model_validator
from redis.exceptions import RedisError

from aweb.agent_state import GRANT_ENDED_SECONDS, ReportedState
from aweb.automation_runs import (
    ReportedAutomation,
    ReportedRun,
    follow_agents,
    forget_gone,
    keep_automations,
    keep_membership,
    keep_runs,
    reporting_teams,
)
from aweb.answering_person import nearest_human, resolve_answering_person
from aweb.application_state import application_registry_client
from aweb.deps import get_db, get_redis
from aweb.events import TeamAgentStatesChangedEvent, queue_team_event
from aweb.routes.service_registration import _public_service_url, _service_base
from aweb.routes.signed_requests import (
    Closed,
    clock_wrong,
    malformed,
    read_closed,
    refuse,
    verify_signed,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/machines", tags=["agent-states"])

REPORT_TYPE = b"aweb.agent-states/1\n"
MAX_REPORT_BYTES = 262144
MAX_AGENTS = 1000
MAX_AUTOMATIONS = 200
MAX_RUNS = 1000
# What this service takes in a report beside the states (docs/automation-runs.md).
TAKES = ["runs"]
# A computer's clock may be this far from the service's.
REPORT_SKEW = timedelta(seconds=30)
REPORTS_APART = timedelta(seconds=5)
# A computer speaks at least this often, in seconds; it is silent after twice
# this.
NEXT_WITHIN = 300
# What its registry said of a computer counts this long.
CHECKED_FOR = timedelta(hours=1)
# A computer silent this long is forgotten.
FORGOTTEN_AFTER = timedelta(days=30)
FORGET_EVERY = timedelta(days=1)
# The registry of a run's team does not say now who is a member.
TEAM_NOT_READ = "team_not_read"
FORGET_AT_ONCE = 1000


class _Machine(Closed):
    id: str = Field(pattern="^did:aw:", max_length=256)
    did_key: str = Field(max_length=256)
    domain: str = Field(max_length=253)


class _AgentState(Closed):
    agent: Annotated[str, Field(pattern="^did:key:", max_length=256)] | None = None
    grant: str | None = None
    state: ReportedState | None

    @model_validator(mode="after")
    def _names_one(self):
        if (self.agent is None) == (self.grant is None):
            raise ValueError("an entry names an agent or a grant")
        if self.grant is not None and str(UUID(self.grant)) != self.grant:
            raise ValueError("a grant is named by its ID")
        return self

    @property
    def subject(self) -> str:
        return self.agent or self.grant or ""


class _Report(Closed):
    machine: _Machine
    service_url: str
    made_at: str
    whole: bool
    agents: list[_AgentState] = Field(max_length=MAX_AGENTS)
    # None: the computer says nothing of them.
    automations: list[ReportedAutomation] | None = Field(
        default=None, max_length=MAX_AUTOMATIONS
    )
    runs: list[ReportedRun] | None = Field(default=None, max_length=MAX_RUNS)

    @property
    def subjects(self) -> set[str]:
        return {entry.subject for entry in self.agents} | {
            run.subject for run in self.runs or () if run.subject
        }


class _SignedReport(Closed):
    report: str
    signature: str


class NamedAutomation(BaseModel):
    team: str
    name: str


class NotTaken(BaseModel):
    agent: str | None = None
    grant: str | None = None
    automation: NamedAutomation | None = None
    run: str | None = None
    code: str


class ReportAnswer(BaseModel):
    next_within: int
    send_whole: bool
    not_taken: list[NotTaken]
    takes: list[str] = TAKES


async def _machine_person(machine: _Machine, registry) -> str:
    """The person that the computer answers to, by its registry now."""
    subject = {"id": machine.id, "did_key": machine.did_key}
    evidence = await registry.id_chain_evidence(None, subject, domain=machine.domain)
    result = verify_id_chain(
        None, subject=subject, evidence=evidence, domain=machine.domain
    )
    if result["outcome"] == "unavailable":
        raise refuse(
            503, "registry_unavailable", "The computer's registry could not be read."
        )
    person = nearest_human(result, member_did_aw=machine.id)
    if person is None:
        raise refuse(
            403,
            "machine_invalid",
            f"The computer's ID could not be verified: {result['reason']}.",
        )
    return person


async def _is_member(registry, team_id: str, person: str) -> bool | None:
    """Whether the computer's person is an active member of a run's team; None
    when its registry does not say now, which spoils no other entry."""
    try:
        member = await resolve_answering_person(
            registry, team_id=team_id, did_aw=person
        )
    except HTTPException as exc:
        if exc.status_code != 503:
            raise
        return None
    return member.certificate_id is not None and not member.revoked


async def _whose(
    aweb, report: _Report
) -> tuple[dict[str, str], dict[str, str], set[str]]:
    """For each subject of the report that is this computer's the person it was
    found to answer to, or for a grant its team; why the others are not; and
    the domains that the chains of its agents name for it."""
    machine = report.machine.id
    named = {entry.subject for entry in report.agents}
    own: dict[str, str] = {}
    known: set[str] = set()
    domains: set[str] = set()
    for row in await aweb.fetch_all(
        """
        SELECT did_key, answers_to_did_aw, answers_to_machine_id,
               answers_to_machine_domain
        FROM {{tables.agents}} WHERE did_key = ANY($1::text[]) AND deleted_at IS NULL
        """,
        [entry.agent for entry in report.agents if entry.agent],
    ):
        known.add(row["did_key"])
        if row["answers_to_machine_id"] == machine:
            own[row["did_key"]] = row["answers_to_did_aw"]
            domains.add(row["answers_to_machine_domain"])
    for row in await aweb.fetch_all(
        """
        SELECT grant_id::text AS grant_id, team_id, machine_id
        FROM {{tables.identity_session_grants}}
        WHERE grant_id = ANY($1::uuid[]) AND machine_id IS NOT NULL
          AND LEAST(expires_at, revoked_at) > now() - $2::int * interval '1 second'
        """,
        [entry.grant for entry in report.agents if entry.grant],
        GRANT_ENDED_SECONDS,
    ):
        known.add(row["grant_id"])
        if row["machine_id"] == machine:
            own[row["grant_id"]] = row["team_id"]
    not_own = {
        subject: "not_this_computers" if subject in known else "agent_not_found"
        for subject in named - own.keys()
    }
    return own, not_own, domains


async def _tell_teams(aweb, redis, subjects: list[str]) -> None:
    """Tell whoever watches the teams of subjects that states have changed. The
    report is taken already, so a failure here is no refusal of it: a stream
    says it again by itself (routes/dashboard.py)."""
    if redis is None or not subjects:
        return
    teams = await aweb.fetch_all(
        """
        SELECT team_id FROM {{tables.agents}}
        WHERE did_key = ANY($1::text[]) AND deleted_at IS NULL
        UNION
        SELECT team_id FROM {{tables.identity_session_grants}}
        WHERE grant_id = ANY($2::uuid[])
        """,
        [subject for subject in subjects if subject.startswith("did:key:")],
        [subject for subject in subjects if not subject.startswith("did:key:")],
    )
    try:
        async with redis.pipeline(transaction=False) as pipeline:
            for row in teams:
                queue_team_event(
                    pipeline, TeamAgentStatesChangedEvent(team_id=row["team_id"])
                )
            await pipeline.execute()
    except RedisError:
        logger.warning("Agents' changed states were not announced", exc_info=True)


async def _forget_silent(request: Request, aweb, now: datetime) -> None:
    """Once a day in each process, forget the computers silent for long."""
    state = request.app.state
    if now < getattr(state, "machines_forgotten_at", now - FORGET_EVERY) + FORGET_EVERY:
        return
    state.machines_forgotten_at = now
    gone = await aweb.fetch_all(
        """
        DELETE FROM {{tables.machines}} WHERE machine_id IN (
            SELECT machine_id FROM {{tables.machines}} WHERE heard_at < $1
            LIMIT $2 FOR UPDATE SKIP LOCKED)
        RETURNING machine_id
        """,
        now - FORGOTTEN_AFTER,
        FORGET_AT_ONCE,
    )
    if len(gone) == FORGET_AT_ONCE:
        # The next report goes on.
        state.machines_forgotten_at = now - FORGET_EVERY


def _too_soon():
    refusal = refuse(
        429, "too_many_reports", "This computer reports too often. Try again shortly."
    )
    refusal.headers = {"Retry-After": str(int(REPORTS_APART.total_seconds()))}
    return refusal


@router.post(
    "/agent-states", response_model=ReportAnswer, response_model_exclude_none=True
)
async def report_states(
    request: Request, db=Depends(get_db), redis=Depends(get_redis)
) -> ReportAnswer:
    """POST /v1/machines/agent-states: a computer's signed report of what its
    agents do, or that it is there."""
    raw = await request.body()
    if len(raw) > MAX_REPORT_BYTES:
        raise refuse(413, "report_too_large", "The report is too large.")
    signed = read_closed(_SignedReport, raw, "report")
    report: _Report = read_closed(_Report, signed.report, "report")
    machine = report.machine
    if len({entry.subject for entry in report.agents}) != len(report.agents):
        raise malformed("report")
    verify_signed(
        machine.did_key, REPORT_TYPE, signed.report, signed.signature, "report"
    )
    here = _service_base(request, _public_service_url(request))
    if report.service_url.rstrip("/") != here:
        raise refuse(
            422,
            "service_url_mismatch",
            f"The report names another service than {here}.",
        )
    now = datetime.now(UTC)
    try:
        made_at = parse_zoned_timestamp(report.made_at)
    except ValueError:
        raise malformed("report") from None
    if abs(now - made_at) > REPORT_SKEW:
        raise clock_wrong(service_time=now.isoformat())

    aweb = db.get_manager("aweb")
    kept = await aweb.fetch_one(
        "SELECT * FROM {{tables.machines}} WHERE machine_id = $1", machine.id
    )
    if kept is not None:
        if made_at <= kept["made_at"]:
            raise refuse(
                409, "report_not_newer", "A newer report of this computer was taken."
            )
        if now - kept["heard_at"] < REPORTS_APART:
            raise _too_soon()
    own, not_own, domains = (
        await _whose(aweb, report) if report.agents else ({}, {}, set())
    )
    if kept is None and not own:
        # No registry is asked, and nothing kept, for a stranger's word.
        raise refuse(
            404, "machine_unknown", "No agent of this computer is known here yet."
        )
    if kept is not None:
        domains.add(kept["domain"])
    if domains and machine.domain not in domains:
        # Only a registry that this service has reason to ask is asked. A run
        # that named its computer gives no domain; its grant's ID is the reason.
        raise refuse(
            403, "machine_invalid", "The computer's ID is known here in another domain."
        )
    registry = application_registry_client(request.app.state)
    if (
        kept is None
        or kept["did_key"] != machine.did_key
        or now - kept["checked_at"] > CHECKED_FOR
    ):
        person, checked_at = await _machine_person(machine, registry), now
    else:
        person, checked_at = kept["person_id"], kept["checked_at"]
    member_of: dict[str, bool | None] = {}
    for entry in report.agents:
        whose = own.get(entry.subject)
        if whose is None:
            continue
        if entry.grant:
            if whose not in member_of:
                member_of[whose] = await _is_member(registry, whose, person)
            theirs = member_of[whose]
        else:
            theirs = whose == person
        if not theirs:
            del own[entry.subject]
            not_own[entry.subject] = (
                TEAM_NOT_READ if theirs is None else "not_this_computers"
            )

    taken = [entry for entry in report.agents if entry.subject in own]
    async with aweb.transaction() as tx:
        first = await tx.fetch_one(
            """
            INSERT INTO {{tables.machines}} AS m
                (machine_id, did_key, person_id, checked_at, made_at, heard_at, next_within,
                 domain)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $9)
            ON CONFLICT (machine_id) DO UPDATE
            SET did_key = EXCLUDED.did_key, person_id = EXCLUDED.person_id,
                checked_at = EXCLUDED.checked_at, made_at = EXCLUDED.made_at,
                heard_at = EXCLUDED.heard_at, next_within = EXCLUDED.next_within,
                domain = EXCLUDED.domain
            WHERE m.made_at < EXCLUDED.made_at AND m.heard_at <= $8
            RETURNING machine_id
            """,
            machine.id,
            machine.did_key,
            person,
            checked_at,
            made_at,
            now,
            NEXT_WITHIN,
            now - REPORTS_APART,
            machine.domain,
        )
        if first is None:
            # Another report of this computer came in between.
            raise _too_soon()
        changed = []
        if report.whole:
            changed += await tx.fetch_all(
                """
                DELETE FROM {{tables.agent_states}}
                WHERE machine_id = $1 AND subject <> ALL($2::text[])
                RETURNING subject
                """,
                machine.id,
                # What was kept of a run whose team could not be read stays.
                [
                    entry.subject
                    for entry in report.agents
                    if entry.subject in own or not_own[entry.subject] == TEAM_NOT_READ
                ],
            )
        if taken:
            changed += await tx.fetch_all(
                """
                INSERT INTO {{tables.agent_states}}
                    (subject, machine_id, state, state_at)
                SELECT subject, $1, state, $4
                FROM unnest($2::text[], $3::text[]) AS said(subject, state)
                WHERE NOT EXISTS (
                    SELECT 1 FROM {{tables.agent_states}} same
                    WHERE same.subject = said.subject AND same.machine_id = $1
                      AND same.state IS NOT DISTINCT FROM said.state)
                ORDER BY subject
                ON CONFLICT (subject) DO UPDATE
                SET machine_id = EXCLUDED.machine_id, state = EXCLUDED.state,
                    state_at = EXCLUDED.state_at
                RETURNING subject
                """,
                machine.id,
                [entry.subject for entry in taken],
                [entry.state for entry in taken],
                now,
            )
        if kept is not None and now - kept["heard_at"] > 2 * timedelta(
            seconds=kept["next_within"]
        ):
            # It was silent: what it said of each of its agents is true again.
            changed += await tx.fetch_all(
                "SELECT subject FROM {{tables.agent_states}} WHERE machine_id = $1",
                machine.id,
            )
    await _tell_teams(aweb, redis, [row["subject"] for row in changed])
    await _forget_silent(request, aweb, now)
    return ReportAnswer(
        next_within=NEXT_WITHIN,
        send_whole=kept is None and not report.whole,
        not_taken=[
            NotTaken(agent=entry.agent, grant=entry.grant, code=not_own[entry.subject])
            for entry in report.agents
            if entry.subject in not_own
        ],
    )
