"""Dashboard read endpoints for hosted dashboard clients.

Authenticated with X-Dashboard-Token (JWT containing team_ids).
All endpoints are read-only.
"""

from __future__ import annotations

from aweb.member_team_key import current_member_sql

from aweb.application_state import application_registry_client
from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql

from aweb.human_kind import agent_listing_predicate_sql, effective_agent_type

import asyncio
import json
import random
import logging
import time
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from awid.team_ids import parse_team_id
from aweb.awid_error_handling import (
    AWID_DEPENDENCY_ERRORS,
    awid_dependency_http_exception,
)
from aweb.config import get_settings
from aweb.connection_scope import database_connection_error
from aweb.deps import get_db, get_redis
from aweb.event_types import TransportEventType
from aweb.events import (
    TeamAgentStatesChangedEvent,
    TeamAutomationRunsChangedEvent,
    team_events_channel_name,
)
from aweb.grant_liveness_policy import GrantLivenessFailurePolicy
from aweb.presence_transitions import team_online_aliases
from aweb.workspace_activity import latest_workspace_activity, workspace_activity_by_id
from aweb.redis_subscriptions import raw_subscription
from aweb.team_auth import verify_dashboard_token

router = APIRouter(tags=["dashboard"])
logger = logging.getLogger(__name__)

DASHBOARD_KEEPALIVE_SECONDS = 30.0
DASHBOARD_PUBSUB_POLL_SECONDS = 1.0
# Changes of agents' states within this time are one event on a stream.
STATES_GATHERED_SECONDS = 5.0
# A stream says unasked that they may have changed when a time drawn between
# these has passed: no report tells that a computer has gone silent
# (docs/agent-state.md), and not all pages read together.
STATES_READ_AGAIN_SECONDS = (240.0, 360.0)
# What computers report, gathered so and said again so.
REPORTED = {
    TransportEventType.AGENT_STATES_CHANGED.value: TeamAgentStatesChangedEvent,
    TransportEventType.AUTOMATION_RUNS_CHANGED.value: TeamAutomationRunsChangedEvent,
}


# ---------------------------------------------------------------------------
# Auth helper
# ---------------------------------------------------------------------------


def _get_dashboard_secret(request: Request) -> str:
    secret = getattr(request.app.state, "dashboard_jwt_secret", None)
    if not secret:
        settings = get_settings()
        secret = settings.dashboard_jwt_secret
    return secret or ""


async def _require_dashboard_auth(
    request: Request, team_id: str, *, allow_public: bool = True
) -> dict[str, Any]:
    """Public directory reads may be anonymous; activity requires a dashboard JWT."""
    if not allow_public:
        return _verify_dashboard_auth(request, team_id)
    token = request.headers.get("X-Dashboard-Token")
    try:
        visibility = await _get_team_visibility(request, team_id)
    except HTTPException:
        if not token:
            raise
        visibility = "private"

    if visibility == "public":
        return {"user_id": "", "team_ids": [team_id]}

    return _verify_dashboard_auth(request, team_id)


def _verify_dashboard_auth(request: Request, team_id: str) -> dict[str, Any]:
    token = request.headers.get("X-Dashboard-Token")
    if not token:
        raise HTTPException(status_code=401, detail="Missing X-Dashboard-Token header")

    secret = _get_dashboard_secret(request)
    try:
        return verify_dashboard_token(token, secret, required_team=team_id)
    except ValueError as e:
        msg = str(e)
        if "not configured" in msg:
            raise HTTPException(status_code=500, detail="Dashboard auth misconfigured")
        if "not authorized" in msg:
            raise HTTPException(status_code=403, detail="Not authorized for this team")
        raise HTTPException(status_code=401, detail=msg)


def _state_redis(request: Request):
    """The application's Redis, or None.

    Read from app.state rather than injected, so an embedding application that
    calls these route functions in process with (request, team_id, db) gets
    the same presence observations as an HTTP caller.
    """
    return getattr(request.app.state, "redis", None)


async def _get_team_visibility(request: Request, team_id: str) -> str:
    try:
        domain, team_name = parse_team_id(team_id)
    except ValueError:
        return "private"

    registry_client = application_registry_client(request.app.state)

    try:
        team = await registry_client.get_team(domain, team_name)
    except AWID_DEPENDENCY_ERRORS as exc:
        logger.warning(
            "AWID registry dependency failed for team visibility lookup: %s",
            team_id,
            exc_info=True,
        )
        raise awid_dependency_http_exception(
            exc, operation="AWID dashboard team visibility lookup"
        ) from exc
    except Exception as exc:
        if database_connection_error(exc) is not None:
            raise
        logger.exception(
            "Unexpected AWID registry dependency error for team visibility lookup: %s",
            team_id,
        )
        raise awid_dependency_http_exception(
            exc, operation="AWID dashboard team visibility lookup"
        ) from exc

    if team is None:
        return "private"
    return getattr(team, "visibility", "private")


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class AgentSummary(BaseModel):
    agent_id: str
    alias: str
    did_key: str
    human_name: str
    address: Optional[str]
    agent_type: str
    status: str
    identity_scope: str
    last_seen: Optional[str]
    workspace_path: Optional[str]
    created_at: str


class AgentDetail(BaseModel):
    agent_id: str
    alias: str
    did_key: str
    did_aw: Optional[str]
    address: Optional[str]
    status: str
    identity_scope: str
    human_name: str
    agent_type: str
    created_at: str


class UsageMetrics(BaseModel):
    team_id: str
    messages_sent: int
    active_agents: int
    since: Optional[str]
    until: Optional[str]


class DashboardEventSnapshot(BaseModel):
    team_id: str
    online_aliases: list[str]
    timestamp: str


# ---------------------------------------------------------------------------
# Dashboard SSE helpers
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _format_sse(event_name: str, payload: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"


async def _build_dashboard_snapshot(
    db, redis, *, team_id: str, request: Request
) -> dict[str, Any]:
    online_aliases = await team_online_aliases(
        db.get_manager("aweb"),
        redis,
        team_id=team_id,
        registry_client=application_registry_client(request.app.state),
        request=request,
        failure_policy=GrantLivenessFailurePolicy.OMIT_UNPROVEN,
    )
    snapshot = DashboardEventSnapshot(
        team_id=team_id,
        online_aliases=online_aliases,
        timestamp=_utc_now_iso(),
    )
    return snapshot.model_dump()


async def _sse_dashboard_events(
    *, request: Request, db, redis, team_id: str, until: int
):
    """The team's events until ``until``, the end of the token that opened the
    stream: whoever may still read the team gets a new token and opens it again."""
    channel = team_events_channel_name(team_id)
    async with raw_subscription(redis, channel) as pubsub:
        yield ": keepalive\n\n"
        yield _format_sse(
            "connected",
            {"type": "connected", "team_id": team_id, "timestamp": _utc_now_iso()},
        )

        snapshot = await _build_dashboard_snapshot(
            db, redis, team_id=team_id, request=request
        )
        yield _format_sse("snapshot", {"type": "snapshot", **snapshot})

        loop = asyncio.get_running_loop()
        last_keepalive = loop.time()
        changed: set[str] = set()
        last_states = last_keepalive - STATES_GATHERED_SECONDS
        read_again = random.uniform(*STATES_READ_AGAIN_SECONDS)

        while True:
            if await request.is_disconnected():
                return

            try:
                message = await pubsub.get_message(
                    ignore_subscribe_messages=True,
                    timeout=DASHBOARD_PUBSUB_POLL_SECONDS,
                )
            except Exception:
                logger.warning(
                    "Dashboard team-events pubsub read failed", exc_info=True
                )
                return

            if time.time() >= until:
                return

            now = loop.time()

            if message and message.get("type") == "message":
                try:
                    raw_payload = message.get("data")
                    if isinstance(raw_payload, bytes):
                        raw_payload = raw_payload.decode("utf-8")
                    payload = json.loads(raw_payload)
                    if not isinstance(payload, dict) or not isinstance(
                        payload.get("type"), str
                    ):
                        raise ValueError("Expected an event object with a named type")
                    event_type = payload["type"]
                except (UnicodeDecodeError, ValueError, TypeError):
                    logger.warning("Ignoring malformed dashboard team-event frame")
                    continue
                # Older/external publishers may still send sensitive messaging
                # events. Team access never establishes message participation.
                if event_type in REPORTED:
                    changed.add(event_type)
                elif not event_type.startswith(("message.", "chat.")):
                    yield _format_sse(event_type, payload)

            since_states = now - last_states
            if since_states >= read_again:
                changed = set(REPORTED)
            if changed and since_states >= STATES_GATHERED_SECONDS:
                for event_type, event in REPORTED.items():
                    if event_type in changed:
                        yield _format_sse(event_type, event(team_id=team_id).to_dict())
                changed, last_states = set(), now
                read_again = random.uniform(*STATES_READ_AGAIN_SECONDS)

            if now - last_keepalive >= DASHBOARD_KEEPALIVE_SECONDS:
                yield ": keepalive\n\n"
                last_keepalive = now


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/v1/teams/{team_id:path}/agents")
async def list_team_agents(request: Request, team_id: str, db=Depends(get_db)) -> dict:
    await _require_dashboard_auth(request, team_id)
    aweb_db = db.get_manager("aweb")

    rows = await aweb_db.fetch_all(
        f"""
        SELECT a.agent_id, a.alias, a.did_key, a.human_name, {verified_identity_field_sql(IdentityProjectionField.ADDRESS, agent="a")} AS address, a.agent_type, a.human_verified_key,
               a.status, a.identity_scope, a.created_at
        FROM {{{{tables.agents}}}} a
        WHERE a.team_id = $1 AND {current_member_sql("a")}
          AND {agent_listing_predicate_sql("a")}
        ORDER BY a.alias
        """,
        team_id,
    )
    workspace_rows = await aweb_db.fetch_all(
        """SELECT workspace_id, agent_id, workspace_path FROM {{tables.workspaces}}
           WHERE team_id=$1 AND deleted_at IS NULL
           ORDER BY last_seen_at DESC NULLS LAST, created_at DESC, workspace_id""",
        team_id,
    )
    activity = await workspace_activity_by_id(
        aweb_db,
        _state_redis(request),
        workspace_ids=[str(row["workspace_id"]) for row in workspace_rows],
        registry_client=application_registry_client(request.app.state),
        request=request,
        failure_policy=GrantLivenessFailurePolicy.OMIT_UNPROVEN,
    )
    selected = latest_workspace_activity(workspace_rows, activity)

    return {
        "agents": [
            AgentSummary(
                agent_id=str(r["agent_id"]),
                alias=r["alias"],
                did_key=r["did_key"],
                human_name=r["human_name"],
                address=r.get("address"),
                agent_type=effective_agent_type(r),
                status=r["status"],
                identity_scope=r["identity_scope"],
                last_seen=(
                    observed.last_seen_at.isoformat()
                    if (context := selected.get(str(r["agent_id"]))) is not None
                    and (observed := context.activity) is not None
                    and observed.last_seen_at is not None
                    else None
                ),
                workspace_path=selected[str(r["agent_id"])].workspace["workspace_path"]
                if str(r["agent_id"]) in selected
                else None,
                created_at=r["created_at"].isoformat(),
            ).model_dump()
            for r in rows
        ]
    }


@router.get("/v1/teams/{team_id:path}/agents/{alias}")
async def get_team_agent(
    request: Request, team_id: str, alias: str, db=Depends(get_db)
) -> dict:
    await _require_dashboard_auth(request, team_id)
    aweb_db = db.get_manager("aweb")

    row = await aweb_db.fetch_one(
        f"""
        SELECT agent_id, alias, did_key, {verified_identity_field_sql(IdentityProjectionField.STABLE_DID)} AS did_aw, {verified_identity_field_sql(IdentityProjectionField.ADDRESS)} AS address, status, identity_scope,
               human_name, agent_type, human_verified_key, created_at
        FROM {{{{tables.agents}}}} a
        WHERE a.team_id = $1 AND a.alias = $2 AND {current_member_sql("a")}
          AND {agent_listing_predicate_sql()}
        """,
        team_id,
        alias,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Agent not found")

    return AgentDetail(
        agent_id=str(row["agent_id"]),
        alias=row["alias"],
        did_key=row["did_key"],
        did_aw=row.get("did_aw"),
        address=row.get("address"),
        status=row["status"],
        identity_scope=row["identity_scope"],
        human_name=row["human_name"],
        agent_type=effective_agent_type(row),
        created_at=row["created_at"].isoformat(),
    ).model_dump()


@router.get("/v1/teams/{team_id:path}/events/stream")
async def stream_team_events(
    request: Request,
    team_id: str,
    db=Depends(get_db),
    redis=Depends(get_redis),
):
    token = _verify_dashboard_auth(request, team_id)
    if redis is None:
        raise HTTPException(status_code=503, detail="Redis unavailable")

    # Configuration refusals must precede SSE headers; the snapshot still
    # follows the subscription and performs the actual evidence reads.
    application_registry_client(request.app.state)

    return StreamingResponse(
        _sse_dashboard_events(
            request=request, db=db, redis=redis, team_id=team_id, until=token["exp"]
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/v1/usage")
async def get_usage(
    request: Request,
    team_id: str = Query(...),
    since: Optional[str] = Query(default=None),
    until: Optional[str] = Query(default=None),
    db=Depends(get_db),
) -> dict:
    await _require_dashboard_auth(request, team_id, allow_public=False)
    aweb_db = db.get_manager("aweb")

    since_dt = _parse_optional_datetime(since)
    until_dt = _parse_optional_datetime(until)

    # Count messages
    msg_query = (
        "SELECT COUNT(*)::int AS cnt FROM {{tables.messages}} WHERE team_id = $1"
    )
    msg_params: list = [team_id]
    idx = 2
    if since_dt:
        msg_query += f" AND created_at >= ${idx}"
        msg_params.append(since_dt)
        idx += 1
    if until_dt:
        msg_query += f" AND created_at <= ${idx}"
        msg_params.append(until_dt)

    msg_row = await aweb_db.fetch_one(msg_query, *msg_params)
    messages_sent = msg_row["cnt"] if msg_row else 0

    # Count active agents
    agent_row = await aweb_db.fetch_one(
        "SELECT COUNT(*)::int AS cnt FROM {{tables.agents}} a WHERE a.team_id = $1 AND "
        + current_member_sql("a"),
        team_id,
    )
    active_agents = agent_row["cnt"] if agent_row else 0

    return UsageMetrics(
        team_id=team_id,
        messages_sent=messages_sent,
        active_agents=active_agents,
        since=since,
        until=until,
    ).model_dump()


def _parse_optional_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        raise HTTPException(status_code=422, detail=f"Invalid datetime: {value}")
