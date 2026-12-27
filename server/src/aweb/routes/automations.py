"""A member reads which automations their team has, and their runs
(docs/automation-runs.md)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel

from aweb.auth_context import GRANT_SCOPE_ANY
from aweb.automation_runs import (
    AutomationView,
    RunView,
    automation_runs,
    automations_reported,
    team_automations,
)
from aweb.deps import get_db
from aweb.team_auth_deps import TeamIdentity, team_identity_with_grant_scope

router = APIRouter(prefix="/v1/automations", tags=["automations"])


class AutomationsResponse(BaseModel):
    team_id: str
    reported: bool | None
    incomplete: bool
    automations: list[AutomationView]


class RunsResponse(BaseModel):
    runs: list[RunView]


@router.get("", response_model=AutomationsResponse)
async def list_automations(
    response: Response,
    db=Depends(get_db),
    identity: TeamIdentity = Depends(team_identity_with_grant_scope(GRANT_SCOPE_ANY)),
) -> AutomationsResponse:
    response.headers["Cache-Control"] = "no-store"
    reported, incomplete = await automations_reported(
        db.get_manager("aweb"), identity.team_id
    )
    return AutomationsResponse(
        team_id=identity.team_id,
        reported=reported,
        incomplete=incomplete,
        automations=await team_automations(db.get_manager("aweb"), identity.team_id),
    )


@router.get("/runs", response_model=RunsResponse)
async def list_runs(
    response: Response,
    automation: str = Query(max_length=100),
    machine: str = Query(max_length=256),
    db=Depends(get_db),
    identity: TeamIdentity = Depends(team_identity_with_grant_scope(GRANT_SCOPE_ANY)),
) -> RunsResponse:
    response.headers["Cache-Control"] = "no-store"
    return RunsResponse(
        runs=await automation_runs(
            db.get_manager("aweb"), identity.team_id, machine, automation
        )
    )
