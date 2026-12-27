"""Canonical coordination lifecycle cascade helpers.

This module intentionally owns only OSS coordination lifecycle cleanup:
workspace lifecycle state, agent lifecycle row state when explicitly requested,
chat participant cleanup and presence cleanup. Registry/address operations, custody material
outside the aweb.agents row, API keys, and audit records belong to callers.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import StrEnum
from typing import Literal
from uuid import UUID, uuid4

from awid.registry import RegistryClient
from fastapi import Request
from pgdbm import TransactionManager
from redis.asyncio import Redis

from .identity_scope import normalize_identity_scope
from .member_status import MemberStatus
from .request_evidence import request_evidence, sealed_commit
from .grant_liveness_policy import GrantLivenessFailurePolicy
from .lifecycle_agent import (
    AgentDisposition,
    AgentDispositionConflict,
    apply_agent_disposition_on,
    clear_agent_coordination_on,
)
from .agent_wake import did_wake_key, send_agent_wakes
from .recipient_changes import append_change_targets, ChangeTarget
from .connection_scope import connection_scope
from .messaging.waiting import unregister_waiting_strict
from .presence import clear_workspace_presence
from .presence_due import note_presence
from .workspace_activity import (
    WorkspaceActivityRefusal,
    workspace_activity_by_id,
    workspace_stale_cutoff,
)

logger = logging.getLogger(__name__)

LifecycleOperation = Literal[
    "delete_local_workspace",
    "cleanup_agent_coordination_state",
    "agent_deleted_cascade",
    "archive_global_agent",
]
WorkspaceScope = Literal["explicit", "latest_for_agent", "all_for_agent"]
ActorType = Literal["agent", "human", "support", "system"]
PresenceCleanupStatus = Literal[
    "not_run",
    "planned",
    "pending",
    "cleared",
    "skipped_no_redis",
    "failed",
]
PostCommitStatus = Literal[
    "not_run",
    "pending",
    "completed",
    "failed",
    "skipped_no_redis",
]


@dataclass(frozen=True)
class LifecycleActor:
    actor_id: str | None
    actor_type: ActorType
    authority: str


@dataclass(frozen=True)
class LifecycleCascadeRequest:
    operation: LifecycleOperation
    actor: LifecycleActor
    team_id: str | None = None
    target_agent_id: str | None = None
    target_workspace_ids: tuple[str, ...] = ()
    workspace_scope: WorkspaceScope = "explicit"
    reason: str | None = None
    ticket_id: str | None = None
    dry_run: bool = False
    require_identity_scope: Literal["local", "global"] | None = None
    require_lifetime: Literal["ephemeral", "persistent"] | None = None
    stale_before: datetime | None = None
    deleted_at: datetime | None = None
    mark_local_agent_deleted: bool = False
    agent_disposition: AgentDisposition | None = None


def _requested_disposition(request: LifecycleCascadeRequest) -> AgentDisposition:
    """Adapt the released local-delete boolean to the named lifecycle choice."""
    if request.agent_disposition is not None:
        return request.agent_disposition
    if request.mark_local_agent_deleted:
        return AgentDisposition.DELETED
    return AgentDisposition.PRESERVED


@dataclass(frozen=True)
class LifecycleError:
    """Lifecycle error.

    ``code`` is the stable contract field. ``message`` is diagnostic text for
    humans and may change.
    """

    code: str
    message: str
    target: str | None = None
    # When a still-active workspace becomes releasable (aweb-aehv).
    stale_after: datetime | None = None


@dataclass(frozen=True)
class WorkspaceLifecycleChange:
    workspace_id: str
    team_id: str
    alias: str
    agent_id: str | None
    action: str
    status: str
    identity_scope: str | None = None


@dataclass(frozen=True)
class LifecycleOutboxReplayResult:
    attempted_count: int = 0
    delivered_count: int = 0
    pending_count: int = 0
    chat_waiting_cleared_count: int = 0
    presence_cleared_count: int = 0
    failed_effect_kinds: tuple[str, ...] = ()
    pending_effect_kinds: tuple[str, ...] = ()
    skipped_no_redis: bool = False


@dataclass(frozen=True)
class LifecycleCascadeResult:
    operation: str
    dry_run: bool
    target_agent_id: str | None
    workspace_changes: tuple[WorkspaceLifecycleChange, ...] = ()
    planned_mutations: tuple[str, ...] = ()
    completed_mutations: tuple[str, ...] = ()
    chat_participant_cleanup_count: int = 0
    chat_waiting_cleanup_status: PresenceCleanupStatus = "not_run"
    chat_waiting_session_clear_count: int = 0
    chat_waiting_cleared_count: int | None = None
    presence_cleanup_status: PresenceCleanupStatus = "not_run"
    presence_cleared_count: int | None = None
    post_commit_status: PostCommitStatus = "not_run"
    outbox_operation_id: str | None = None
    identity_deleted: bool = False
    identity_archived: bool = False
    identity_retired: bool = False
    errors: tuple[LifecycleError, ...] = ()


_VALID_OPERATIONS = {
    "delete_local_workspace",
    "cleanup_agent_coordination_state",
    "agent_deleted_cascade",
    "archive_global_agent",
}
_VALID_SCOPES = {"explicit", "latest_for_agent", "all_for_agent"}


def _planned_mutations(request: LifecycleCascadeRequest) -> tuple[str, ...]:
    mutations = [
        "workspace.soft_delete",
        "chat_participants.remove",
        "session_admission_leases.release",
        "grant_liveness.clear",
        "control_signals.consume",
        "chat_waiting.clear",
        "presence.clear",
    ]
    if isinstance(request.agent_disposition, AgentDisposition):
        mutations.append(f"agent.{request.agent_disposition.value}")
    if request.mark_local_agent_deleted:
        mutations.append("agent.mark_local_deleted")
    if request.operation == "archive_global_agent":
        mutations.append("agent.archive_global")
    return tuple(mutations)


def _error_result(
    request: LifecycleCascadeRequest,
    errors: list[LifecycleError],
    *,
    workspace_changes: tuple[WorkspaceLifecycleChange, ...] = (),
    chat_participant_cleanup_count: int = 0,
    presence_cleanup_status: PresenceCleanupStatus = "not_run",
) -> LifecycleCascadeResult:
    return LifecycleCascadeResult(
        operation=request.operation,
        dry_run=request.dry_run,
        target_agent_id=request.target_agent_id,
        workspace_changes=workspace_changes,
        planned_mutations=_planned_mutations(request),
        chat_participant_cleanup_count=chat_participant_cleanup_count,
        presence_cleanup_status=presence_cleanup_status,
        errors=tuple(errors),
    )


def _validate_request(request: LifecycleCascadeRequest) -> list[LifecycleError]:
    errors: list[LifecycleError] = []
    if request.operation not in _VALID_OPERATIONS:
        errors.append(
            LifecycleError(
                code="unknown_lifecycle_operation",
                message=f"Unknown lifecycle operation: {request.operation}",
            )
        )
    if request.workspace_scope not in _VALID_SCOPES:
        errors.append(
            LifecycleError(
                code="unknown_workspace_scope",
                message=f"Unknown workspace scope: {request.workspace_scope}",
            )
        )
    if request.workspace_scope == "explicit" and not request.target_workspace_ids:
        errors.append(
            LifecycleError(
                code="missing_workspace_scope_target",
                message="Explicit workspace scope requires target_workspace_ids.",
            )
        )
    if (
        request.workspace_scope in {"latest_for_agent", "all_for_agent"}
        and not request.target_agent_id
    ):
        errors.append(
            LifecycleError(
                code="missing_agent_scope_target",
                message="Agent workspace scope requires target_agent_id.",
            )
        )
    if request.operation == "archive_global_agent" and not request.target_agent_id:
        errors.append(
            LifecycleError(
                code="global_archive_requires_agent_target",
                message="Global archive requires target_agent_id.",
            )
        )
    if (
        request.operation == "archive_global_agent"
        and request.workspace_scope != "all_for_agent"
    ):
        errors.append(
            LifecycleError(
                code="global_archive_requires_all_agent_workspaces",
                message="Global archive must clean all active workspaces for the target agent.",
            )
        )
    required_archive_scope = request.require_identity_scope or (
        normalize_identity_scope(request.require_lifetime)
        if request.require_lifetime
        else None
    )
    if (
        request.operation == "archive_global_agent"
        and required_archive_scope != "global"
    ):
        errors.append(
            LifecycleError(
                code="global_archive_requires_global_scope",
                message="Global archive requires require_identity_scope='global'.",
            )
        )
    if request.operation == "archive_global_agent" and request.mark_local_agent_deleted:
        errors.append(
            LifecycleError(
                code="conflicting_agent_lifecycle_action",
                message="Global archive cannot also mark a local agent deleted.",
            )
        )
    if request.agent_disposition is not None and not isinstance(
        request.agent_disposition, AgentDisposition
    ):
        errors.append(
            LifecycleError(
                code="invalid_agent_disposition",
                message="agent_disposition requires an AgentDisposition value.",
            )
        )
    if request.agent_disposition is not None and not request.target_agent_id:
        errors.append(
            LifecycleError(
                code="agent_disposition_requires_target",
                message="Named agent disposition requires target_agent_id.",
            )
        )
    if request.agent_disposition is not None and (
        request.mark_local_agent_deleted or request.operation == "archive_global_agent"
    ):
        errors.append(
            LifecycleError(
                code="conflicting_agent_lifecycle_action",
                message="Use either the named disposition or released lifecycle options.",
            )
        )
    return errors


def _workspace_id_values(workspace_ids: tuple[str, ...]) -> list[UUID]:
    return [UUID(str(workspace_id)) for workspace_id in workspace_ids]


async def _load_target_agent(db, request: LifecycleCascadeRequest) -> dict | None:
    if not request.target_agent_id:
        return None
    if request.team_id is None:
        row = await db.fetch_one(
            """
            SELECT agent_id, team_id, identity_scope, status, deleted_at
            FROM {{tables.agents}}
            WHERE agent_id = $1
            """,
            UUID(str(request.target_agent_id)),
        )
    else:
        row = await db.fetch_one(
            """
            SELECT agent_id, team_id, identity_scope, status, deleted_at
            FROM {{tables.agents}}
            WHERE agent_id = $1
              AND team_id = $2
            """,
            UUID(str(request.target_agent_id)),
            request.team_id,
        )
    return None if row is None else dict(row)


async def _load_target_workspaces(db, request: LifecycleCascadeRequest) -> list[dict]:
    select_sql = """
        SELECT
            w.workspace_id,
            w.team_id,
            w.agent_id,
            w.alias,
            w.deleted_at,
            w.last_seen_at,
            w.created_at,
            a.identity_scope AS agent_identity_scope
        FROM {{tables.workspaces}} w
        LEFT JOIN {{tables.agents}} a
          ON a.agent_id = w.agent_id
         AND a.team_id = w.team_id
    """
    if request.workspace_scope == "explicit":
        if request.team_id is None:
            rows = await db.fetch_all(
                select_sql
                + """
        WHERE w.workspace_id = ANY($1::uuid[])
          AND w.deleted_at IS NULL
        ORDER BY w.updated_at DESC, w.workspace_id DESC
                """,
                _workspace_id_values(request.target_workspace_ids),
            )
        else:
            rows = await db.fetch_all(
                select_sql
                + """
        WHERE w.workspace_id = ANY($1::uuid[])
          AND w.team_id = $2
          AND w.deleted_at IS NULL
        ORDER BY w.updated_at DESC, w.workspace_id DESC
                """,
                _workspace_id_values(request.target_workspace_ids),
                request.team_id,
            )
        return [dict(row) for row in rows]

    if request.workspace_scope == "latest_for_agent":
        if request.team_id is None:
            row = await db.fetch_one(
                select_sql
                + """
        WHERE w.agent_id = $1
          AND w.deleted_at IS NULL
        ORDER BY w.updated_at DESC, w.workspace_id DESC
        LIMIT 1
                """,
                UUID(str(request.target_agent_id)),
            )
        else:
            row = await db.fetch_one(
                select_sql
                + """
        WHERE w.agent_id = $1
          AND w.team_id = $2
          AND w.deleted_at IS NULL
        ORDER BY w.updated_at DESC, w.workspace_id DESC
        LIMIT 1
                """,
                UUID(str(request.target_agent_id)),
                request.team_id,
            )
        return [dict(row)] if row is not None else []

    if request.team_id is None:
        rows = await db.fetch_all(
            select_sql
            + """
        WHERE w.agent_id = $1
          AND w.deleted_at IS NULL
        ORDER BY w.updated_at DESC, w.workspace_id DESC
            """,
            UUID(str(request.target_agent_id)),
        )
    else:
        rows = await db.fetch_all(
            select_sql
            + """
        WHERE w.agent_id = $1
          AND w.team_id = $2
          AND w.deleted_at IS NULL
        ORDER BY w.updated_at DESC, w.workspace_id DESC
            """,
            UUID(str(request.target_agent_id)),
            request.team_id,
        )
    return [dict(row) for row in rows]


def _precondition_errors(
    request: LifecycleCascadeRequest, workspaces: list[dict]
) -> list[LifecycleError]:
    errors: list[LifecycleError] = []
    for workspace in workspaces:
        workspace_id = str(workspace["workspace_id"])
        bound_agent = workspace.get("agent_id")
        if request.target_agent_id and (
            bound_agent is None
            or UUID(str(bound_agent)) != UUID(str(request.target_agent_id))
        ):
            errors.append(
                LifecycleError(
                    code="lifecycle_workspace_target_mismatch",
                    message="Explicit workspace targets must belong to the selected agent.",
                    target=workspace_id,
                )
            )
            continue
        identity_scope = str(workspace.get("agent_identity_scope") or "").strip()
        required_scope = request.require_identity_scope or (
            normalize_identity_scope(request.require_lifetime)
            if request.require_lifetime
            else None
        )
        if required_scope and not identity_scope:
            errors.append(
                LifecycleError(
                    code="unknown_identity_scope_no_cleanup",
                    message="Workspace is missing an active bound identity scope.",
                    target=workspace_id,
                )
            )
            continue
        if (
            required_scope
            and normalize_identity_scope(identity_scope) != required_scope
        ):
            code = (
                "global_identity_not_cleanup_eligible"
                if normalize_identity_scope(identity_scope) == "global"
                else "lifecycle_identity_scope_precondition_failed"
            )
            errors.append(
                LifecycleError(
                    code=code,
                    message=(
                        f"Workspace identity scope {identity_scope!r} does not match "
                        f"required scope {required_scope!r}."
                    ),
                    target=workspace_id,
                )
            )
    return errors


def _agent_precondition_errors(
    request: LifecycleCascadeRequest, agent: dict | None
) -> list[LifecycleError]:
    if not request.target_agent_id:
        return []
    if agent is None:
        return [
            LifecycleError(
                code="agent_not_found",
                message="Target agent was not found in the requested team.",
                target=request.target_agent_id,
            )
        ]
    required = (
        request.require_identity_scope
        or ("local" if request.mark_local_agent_deleted else None)
        or (
            normalize_identity_scope(request.require_lifetime)
            if request.require_lifetime
            else None
        )
    )
    if (
        required is not None
        and normalize_identity_scope(agent["identity_scope"]) != required
    ):
        return [
            LifecycleError(
                code="lifecycle_identity_scope_precondition_failed",
                message="Target agent identity scope does not match the required scope.",
                target=request.target_agent_id,
            )
        ]
    if (
        request.agent_disposition == AgentDisposition.PREPARED_REMOVAL
        and agent["status"] != MemberStatus.ACTIVE
    ):
        return [
            LifecycleError(
                code="terminal_agent_cannot_prepare_removal",
                message="Prepared removal requires an active agent.",
                target=request.target_agent_id,
            )
        ]
    return []


class _TargetRead(StrEnum):
    PLAN = "plan"
    LOCK_FOR_CLEANUP = "lock_for_cleanup"


async def lock_workspace_cleanup_targets_on(
    db, *, targets: tuple[LocalWorkspaceTarget, ...], team_id: str
) -> None:
    """Lock the complete workspace set in UUID order before cleanup writes.

    Locking the whole set first, in one order, keeps two cleanups of
    overlapping workspace sets from each waiting for the other's workspace.
    """
    workspace_ids = list({target.workspace_id for target in targets})
    if workspace_ids:
        await db.fetch_all(
            "SELECT workspace_id FROM {{tables.workspaces}} "
            "WHERE workspace_id=ANY($1::uuid[]) AND team_id=$2 "
            "ORDER BY workspace_id FOR UPDATE",
            workspace_ids,
            team_id,
        )


@dataclass(frozen=True)
class _LifecycleTargets:
    workspaces: list[dict]
    errors: list[LifecycleError]
    team_id: str


async def _load_lifecycle_targets(
    db,
    *,
    request: LifecycleCascadeRequest,
    read: _TargetRead,
    redis: Redis | None,
    registry_client: RegistryClient | None,
    request_context: Request | None,
) -> _LifecycleTargets:
    """Resolve targets and enforce lifecycle scope and staleness preconditions.

    Both dry-run and mutation enforce docs/aweb-sot.md:1199–1205.
    """
    agent = await _load_target_agent(db, request)
    workspaces = await _load_target_workspaces(db, request)
    errors = _agent_precondition_errors(request, agent) + _precondition_errors(
        request, workspaces
    )
    # Released embedding requests may omit the team. Resolve exactly one
    # canonical team before any native write; there is no unscoped erasure.
    team_id = (
        request.team_id
        if request.team_id is not None
        else (agent["team_id"] if agent is not None else None)
    )
    if team_id is None:
        # Retained rows also bind an idempotent retry after workspace removal.
        bindings = await db.fetch_all(
            "SELECT DISTINCT team_id FROM {{tables.workspaces}} WHERE workspace_id=ANY($1::uuid[])",
            _workspace_id_values(request.target_workspace_ids),
        )
        workspace_teams = {str(binding["team_id"]) for binding in bindings}
        if len(workspace_teams) == 1:
            team_id = workspace_teams.pop()
    if not isinstance(team_id, str) or not team_id.strip():
        errors.append(
            LifecycleError(
                code="lifecycle_team_scope_required",
                message="Lifecycle cleanup requires one concrete team; an omitted team cannot select multiple teams.",
            )
        )
        team_id = ""
    if not errors:
        if read == _TargetRead.LOCK_FOR_CLEANUP:
            await lock_workspace_cleanup_targets_on(
                db,
                targets=tuple(
                    LocalWorkspaceTarget(
                        workspace_id=UUID(str(row["workspace_id"])),
                        agent_id=UUID(str(row["agent_id"]))
                        if row.get("agent_id") is not None
                        else None,
                    )
                    for row in workspaces
                ),
                team_id=team_id,
            )
        if request.stale_before is not None:
            activity = await workspace_activity_by_id(
                db,
                redis,
                workspace_ids=[str(row["workspace_id"]) for row in workspaces],
                registry_client=registry_client,
                request=request_context,
                failure_policy=GrantLivenessFailurePolicy.REQUIRE_KNOWN,
            )
            for row in workspaces:
                workspace_id = str(row["workspace_id"])
                observation = activity.get(workspace_id)
                if observation is not None and observation.is_newer_than(
                    cutoff=request.stale_before,
                    reserved_at=row["created_at"],
                ):
                    errors.append(
                        LifecycleError(
                            code=WorkspaceActivityRefusal.STILL_ACTIVE,
                            message="Workspace activity is not stale enough for lifecycle cleanup.",
                            target=workspace_id,
                            stale_after=observation.stale_after(
                                reserved_at=row["created_at"]
                            ),
                        )
                    )
    return _LifecycleTargets(
        workspaces=workspaces,
        errors=errors,
        team_id=team_id,
    )


def _workspace_agent_ids(workspaces: list[dict]) -> list[UUID]:
    agent_ids: list[UUID] = []
    seen: set[UUID] = set()
    for workspace in workspaces:
        agent_id = workspace.get("agent_id")
        if agent_id is None:
            continue
        value = UUID(str(agent_id))
        if value not in seen:
            seen.add(value)
            agent_ids.append(value)
    return agent_ids


def _target_agent_ids(
    request: LifecycleCascadeRequest, workspaces: list[dict]
) -> list[UUID]:
    agent_ids = _workspace_agent_ids(workspaces)
    if request.target_agent_id:
        target_agent_id = UUID(str(request.target_agent_id))
        if target_agent_id not in agent_ids:
            agent_ids.append(target_agent_id)
    return agent_ids


async def _plan_chat_participant_count(db, agent_ids: list[UUID], team_id: str) -> int:
    if not agent_ids:
        return 0
    count = await db.fetch_value(
        """
        SELECT COUNT(*)
        FROM {{tables.chat_participants}} p
        JOIN {{tables.chat_sessions}} s
          ON s.session_id = p.session_id
        WHERE p.agent_id = ANY($1::uuid[])
          AND s.team_id = $2
        """,
        agent_ids,
        team_id,
    )
    return int(count or 0)


async def _cleanup_chat_participants(
    db, agent_ids: list[UUID], team_id: str
) -> tuple[tuple[tuple[str, str], ...], int, list[dict]]:
    """Remove live session membership and retain canonical conversation history."""
    if not agent_ids:
        return (), 0, []
    # The participant delete removes participant-state rows (its trigger)
    # and the wait clear updates the session row. A send takes the session
    # row first, for its seq, then the state rows: take every affected
    # session row first too, in one order, so the two never deadlock.
    await db.fetch_all(
        """
        SELECT s.session_id FROM {{tables.chat_sessions}} s
        WHERE s.team_id = $2
          AND (
              s.wait_started_by = ANY($1::uuid[])
              OR EXISTS (
                  SELECT 1 FROM {{tables.chat_participants}} p
                  WHERE p.session_id = s.session_id
                    AND p.agent_id = ANY($1::uuid[])
              )
          )
        ORDER BY s.session_id
        FOR NO KEY UPDATE OF s
        """,
        agent_ids,
        team_id,
    )
    rows = await db.fetch_all(
        """
        DELETE FROM {{tables.chat_participants}} p
        USING {{tables.chat_sessions}} s
        WHERE p.session_id = s.session_id
          AND p.agent_id = ANY($1::uuid[])
          AND s.team_id = $2
        RETURNING p.session_id, p.did
        """,
        agent_ids,
        team_id,
    )
    wait_rows = await db.fetch_all(
        """
        UPDATE {{tables.chat_sessions}}
        SET wait_seconds = NULL,
            wait_started_at = NULL,
            wait_started_by = NULL
        WHERE wait_started_by = ANY($1::uuid[])
          AND team_id = $2
        RETURNING session_id
        """,
        agent_ids,
        team_id,
    )
    affected = {row["session_id"] for row in (*rows, *wait_rows)}
    changes = []
    if affected:
        remaining = await db.fetch_all(
            """SELECT session_id, did FROM {{tables.chat_participants}}
               WHERE session_id = ANY($1::uuid[])""",
            list(affected),
        )
        rows_with_sequences = await append_change_targets(
            db,
            (
                ChangeTarget(
                    did_wake_key(did),
                    "chat_session",
                    session_id,
                    conversation_id=session_id,
                    team_id=team_id,
                )
                for session_id, did in dict.fromkeys(
                    (row["session_id"], row["did"]) for row in remaining
                )
            ),
        )
        changes = [dict(row) for row in rows_with_sequences]
    participants = tuple((str(row["session_id"]), str(row["did"])) for row in rows)
    return participants, len(wait_rows), changes


async def _clear_chat_waiting(
    redis: Redis | None, participants: tuple[tuple[str, str], ...]
) -> tuple[PresenceCleanupStatus, int | None]:
    if not participants:
        return "not_run", 0
    if redis is None:
        return "skipped_no_redis", None
    cleared_count = 0
    try:
        for session_id, did in participants:
            await unregister_waiting_strict(redis, session_id, did)
            cleared_count += 1
        return "cleared", cleared_count
    except Exception:
        logger.warning(
            "Failed to clear lifecycle chat waiting state",
            extra={"participant_count": len(participants)},
            exc_info=True,
        )
        return "failed", None


async def _archive_global_agents(
    db, *, agent_ids: list[UUID], team_id: str, deleted_at: datetime
) -> int:
    """Archive native participation; the embedding host owns custody disposal.

    Implements docs/aweb-sot.md:249–250 and the coordination lifecycle owner
    contract. No hosted columns or credential stores are inspected here.
    """
    if not agent_ids:
        return 0
    rows = await db.fetch_all(
        """UPDATE {{tables.agents}}
        SET deleted_at=$2, status=$4
        WHERE agent_id=ANY($1::uuid[]) AND deleted_at IS NULL
          AND identity_scope='global' AND team_id=$3
        RETURNING agent_id""",
        agent_ids,
        deleted_at,
        team_id,
        MemberStatus.ARCHIVED,
    )
    return len(rows)


def _workspace_changes(
    workspaces: list[dict], *, status: str
) -> tuple[WorkspaceLifecycleChange, ...]:
    return tuple(
        WorkspaceLifecycleChange(
            workspace_id=str(workspace["workspace_id"]),
            team_id=str(workspace["team_id"]),
            alias=str(workspace.get("alias") or ""),
            agent_id=(
                str(workspace["agent_id"])
                if workspace.get("agent_id") is not None
                else None
            ),
            action="soft_delete",
            status=status,
            identity_scope=str(workspace.get("agent_identity_scope") or "local"),
        )
        for workspace in workspaces
    )


async def plan_lifecycle_cascade(
    db,
    request: LifecycleCascadeRequest,
    *,
    redis: Redis | None = None,
    registry_client: RegistryClient | None,
    request_context: Request | None = None,
) -> LifecycleCascadeResult:
    """Return planned coordination lifecycle effects without mutating state.

    The result always reports ``dry_run=True`` because this entry point is a
    planner even if the request itself was not marked dry-run. An empty target
    workspace set still permits target-agent coordination cleanup.
    """
    request = replace(request, dry_run=True)
    errors = _validate_request(request)
    if errors:
        return _error_result(request, errors)

    targets = await _load_lifecycle_targets(
        db,
        request=request,
        read=_TargetRead.PLAN,
        redis=redis,
        registry_client=registry_client,
        request_context=request_context,
    )
    request = replace(request, team_id=targets.team_id)
    workspaces = targets.workspaces
    precondition_errors = targets.errors
    workspace_changes = _workspace_changes(workspaces, status="planned")
    workspace_ids = [str(workspace["workspace_id"]) for workspace in workspaces]
    agent_ids = _target_agent_ids(request, workspaces)
    chat_participant_count = await _plan_chat_participant_count(
        db, agent_ids, targets.team_id
    )

    if precondition_errors:
        return _error_result(
            request,
            precondition_errors,
            workspace_changes=workspace_changes,
            chat_participant_cleanup_count=chat_participant_count,
            presence_cleanup_status="planned",
        )

    return LifecycleCascadeResult(
        operation=request.operation,
        dry_run=True,
        target_agent_id=request.target_agent_id,
        workspace_changes=workspace_changes,
        planned_mutations=_planned_mutations(request),
        chat_participant_cleanup_count=chat_participant_count,
        chat_waiting_cleanup_status="planned" if chat_participant_count else "not_run",
        presence_cleanup_status="planned" if workspace_ids else "not_run",
    )


def _decode_outbox_payload(value) -> dict:
    if isinstance(value, str):
        return json.loads(value)
    return dict(value)


def _lifecycle_side_effects(
    chat_participants: tuple[tuple[str, str], ...],
    presence_ids: list[str],
    *,
    team_id: str,
    chat_changes: list[dict] | None = None,
) -> list[tuple[str, dict]]:
    effects: list[tuple[str, dict]] = []
    if chat_participants:
        effects.append(
            (
                "chat_waiting_clear",
                {
                    "team_id": team_id,
                    "participants": [
                        list(participant) for participant in chat_participants
                    ],
                    **({"changes": chat_changes} if chat_changes else {}),
                },
            )
        )
    if presence_ids:
        effects.append(
            (
                "presence_clear",
                {"team_id": team_id, "workspace_ids": presence_ids},
            )
        )
    return effects


async def _enqueue_lifecycle_side_effects(
    tx,
    *,
    operation_id: UUID,
    team_id: str,
    effects: list[tuple[str, dict]],
) -> None:
    for effect_order, (effect_kind, payload) in enumerate(effects):
        await tx.execute(
            """
            INSERT INTO {{tables.lifecycle_side_effect_outbox}} (
                operation_id, effect_order, team_id, effect_kind, payload_json
            )
            VALUES ($1, $2, $3, $4, $5::jsonb)
            ON CONFLICT (operation_id, effect_order) DO NOTHING
            """,
            operation_id,
            effect_order,
            team_id,
            effect_kind,
            json.dumps(payload, separators=(",", ":"), sort_keys=True),
        )


async def _wake_chat_sessions(
    db, redis: Redis, session_ids: set[str], *, changes=()
) -> None:
    """The remaining participants' streams see the cleared waiting and roster."""
    async with connection_scope() as connections:
        rows = await db.fetch_all(
            "SELECT DISTINCT did FROM {{tables.chat_participants}} WHERE session_id = ANY($1::uuid[])",
            [UUID(session_id) for session_id in session_ids],
        )
        await connections.park()
    if rows:
        sequences: dict[tuple[str, str], int] = {}
        for row in changes:
            key = (row["recipient_key"], row["kind"])
            sequences[key] = max(sequences.get(key, 0), row["seq"])
        await send_agent_wakes(
            redis,
            {did_wake_key(row["did"]): {"chat"} for row in rows},
            sequences=sequences,
        )


async def _deliver_lifecycle_side_effect(
    redis: Redis,
    db,
    *,
    effect_kind: str,
    payload: dict,
) -> tuple[int, int]:
    if effect_kind == "chat_waiting_clear":
        participants = tuple(
            (str(participant[0]), str(participant[1]))
            for participant in payload.get("participants", [])
        )
        status, cleared_count = await _clear_chat_waiting(redis, participants)
        if status != "cleared":
            raise RuntimeError(f"chat waiting cleanup returned {status}")
        await _wake_chat_sessions(
            db,
            redis,
            {session_id for session_id, _ in participants},
            changes=payload.get("changes", ()),
        )
        return int(cleared_count or 0), 0
    if effect_kind == "presence_clear":
        workspace_ids = [str(value) for value in payload.get("workspace_ids", [])]
        status, cleared_count = await _clear_presence(redis, workspace_ids)
        if status != "cleared":
            raise RuntimeError(f"presence cleanup returned {status}")
        await note_presence(redis, team_id=str(payload.get("team_id") or ""))
        return 0, int(cleared_count or 0)
    raise ValueError(f"unknown lifecycle outbox effect kind: {effect_kind}")


async def _claim_lifecycle_effect(db, operation_id, attempted: list[UUID]):
    delay = 0.01
    while True:
        async with connection_scope() as connections:
            row = await db.fetch_one(
                """
                WITH candidate AS (
                    SELECT outbox_id
                    FROM {{tables.lifecycle_side_effect_outbox}}
                    WHERE delivered_at IS NULL
                      AND ($1::uuid IS NOT NULL OR next_attempt_at <= statement_timestamp())
                      AND ($1::uuid IS NULL OR operation_id = $1)
                      AND (claim_expires_at IS NULL OR claim_expires_at <= statement_timestamp())
                      AND outbox_id <> ALL($2::uuid[])
                      AND ($1::uuid IS NULL OR outbox_id = (
                          SELECT outbox_id
                          FROM {{tables.lifecycle_side_effect_outbox}}
                          WHERE delivered_at IS NULL AND operation_id = $1
                            AND outbox_id <> ALL($2::uuid[])
                          ORDER BY next_attempt_at, created_at, effect_order
                          LIMIT 1
                      ))
                    ORDER BY next_attempt_at, created_at, operation_id, effect_order
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE {{tables.lifecycle_side_effect_outbox}} AS outbox
                SET attempt_count = outbox.attempt_count + 1,
                    claim_expires_at = clock_timestamp() + INTERVAL '2 minutes'
                FROM candidate
                WHERE outbox.outbox_id = candidate.outbox_id
                RETURNING outbox.outbox_id, outbox.effect_kind, outbox.payload_json, outbox.attempt_count
                """,
                operation_id,
                attempted,
            )
            waiting = (
                row is None
                and operation_id is not None
                and await db.fetch_value(
                    """
                SELECT EXISTS (
                    SELECT 1 FROM {{tables.lifecycle_side_effect_outbox}}
                    WHERE delivered_at IS NULL AND operation_id = $1
                      AND outbox_id <> ALL($2::uuid[])
                )
                """,
                    operation_id,
                    attempted,
                )
            )
            await connections.park()
        if not waiting:
            return row
        # A competing worker owns this operation's remaining work. Wait for
        # completion or lease expiry without borrowing the pool connection.
        await asyncio.sleep(delay)
        delay = min(delay * 2, 0.5)


async def replay_lifecycle_side_effects(
    db,
    redis: Redis | None,
    *,
    operation_id: UUID | str | None = None,
    limit: int | None = None,
    claim_budget_seconds: float | None = None,
) -> LifecycleOutboxReplayResult:
    """Deliver committed lifecycle side effects at least once.

    A committed claim reserves the row before publishing without using a pooled
    connection. Operation-specific replay waits for competing workers and drains
    the operation by default. A caller's claim budget starts at replay entry
    and leaves any remaining rows pending at expiry. Global replay uses a
    bounded 100-row batch. A crash before settlement leaves the claim
    recoverable after expiry. Presence and chat-waiting clears are idempotent.
    """
    claim_deadline = (
        asyncio.get_running_loop().time() + claim_budget_seconds
        if claim_budget_seconds is not None
        else None
    )
    operation_uuid = UUID(str(operation_id)) if operation_id is not None else None
    row_limit = (
        max(1, limit)
        if limit is not None
        else (2_147_483_647 if operation_uuid is not None else 100)
    )
    if redis is None:
        pending_count = int(
            await db.fetch_value(
                """
                SELECT COUNT(*)
                FROM {{tables.lifecycle_side_effect_outbox}}
                WHERE delivered_at IS NULL
                  AND ($1::uuid IS NULL OR operation_id = $1)
                """,
                operation_uuid,
            )
            or 0
        )
        pending_rows = await db.fetch_all(
            """
            SELECT DISTINCT effect_kind
            FROM {{tables.lifecycle_side_effect_outbox}}
            WHERE delivered_at IS NULL
              AND ($1::uuid IS NULL OR operation_id = $1)
            ORDER BY effect_kind
            """,
            operation_uuid,
        )
        return LifecycleOutboxReplayResult(
            pending_count=pending_count,
            pending_effect_kinds=tuple(str(row["effect_kind"]) for row in pending_rows),
            skipped_no_redis=True,
        )

    attempted: list[UUID] = []
    delivered_count = 0
    chat_waiting_cleared_count = 0
    presence_cleared_count = 0
    failed_effect_kinds: list[str] = []

    for _ in range(row_limit):
        if (
            claim_deadline is not None
            and asyncio.get_running_loop().time() >= claim_deadline
        ):
            break
        claim_timeout = asyncio.timeout_at(claim_deadline)
        try:
            async with claim_timeout:
                row = await _claim_lifecycle_effect(db, operation_uuid, attempted)
        except TimeoutError:
            if not claim_timeout.expired():
                raise
            break
        if row is None:
            break
        attempted.append(row["outbox_id"])
        effect_kind = str(row["effect_kind"])
        failure = None
        try:
            waiting_count, presence_count = await _deliver_lifecycle_side_effect(
                redis,
                db,
                effect_kind=effect_kind,
                payload=_decode_outbox_payload(row["payload_json"]),
            )
        except Exception as exc:
            failure = type(exc).__name__
            logger.warning(
                "Failed to replay lifecycle outbox effect",
                extra={
                    "outbox_id": str(row["outbox_id"]),
                    "effect_kind": effect_kind,
                },
                exc_info=True,
            )
        settled = await db.fetch_value(
            """
            UPDATE {{tables.lifecycle_side_effect_outbox}}
            SET delivered_at = CASE WHEN $3::text IS NULL THEN clock_timestamp() END,
                next_attempt_at = CASE WHEN $3::text IS NULL THEN next_attempt_at ELSE
                    clock_timestamp() + (
                        LEAST(300, 5 * POWER(2, LEAST(attempt_count - 1, 6))::INTEGER)
                        * INTERVAL '1 second'
                    ) END,
                claim_expires_at = NULL,
                last_error = $3
            WHERE outbox_id = $1 AND attempt_count = $2 AND delivered_at IS NULL
            RETURNING TRUE
            """,
            row["outbox_id"],
            row["attempt_count"],
            failure,
        )
        if not settled:
            continue
        if failure is not None:
            failed_effect_kinds.append(effect_kind)
        else:
            delivered_count += 1
            chat_waiting_cleared_count += waiting_count
            presence_cleared_count += presence_count

    pending_count = int(
        await db.fetch_value(
            """
            SELECT COUNT(*)
            FROM {{tables.lifecycle_side_effect_outbox}}
            WHERE delivered_at IS NULL
              AND ($1::uuid IS NULL OR operation_id = $1)
            """,
            operation_uuid,
        )
        or 0
    )
    pending_rows = await db.fetch_all(
        """
        SELECT DISTINCT effect_kind
        FROM {{tables.lifecycle_side_effect_outbox}}
        WHERE delivered_at IS NULL
          AND ($1::uuid IS NULL OR operation_id = $1)
        ORDER BY effect_kind
        """,
        operation_uuid,
    )
    return LifecycleOutboxReplayResult(
        attempted_count=len(attempted),
        delivered_count=delivered_count,
        pending_count=pending_count,
        chat_waiting_cleared_count=chat_waiting_cleared_count,
        presence_cleared_count=presence_cleared_count,
        failed_effect_kinds=tuple(failed_effect_kinds),
        pending_effect_kinds=tuple(str(row["effect_kind"]) for row in pending_rows),
    )


_outbox_replay_tasks: set[asyncio.Task] = set()


def _schedule_replay_after_outer_transaction(
    tx: TransactionManager,
    redis: Redis | None,
    *,
    operation_id: UUID,
    effect_count: int,
) -> None:
    async def _replay_after_transaction_finishes() -> None:
        try:
            while True:
                try:
                    in_transaction = tx.connection.is_in_transaction()
                except Exception:
                    # The outer context may release its pooled connection before
                    # this task observes the final transaction state. The durable
                    # outbox visibility check below still distinguishes commit
                    # (rows visible) from rollback (no rows).
                    break
                if not in_transaction:
                    break
                await asyncio.sleep(0.01)
            await replay_lifecycle_side_effects(
                tx._db,
                redis,
                operation_id=operation_id,
                limit=max(1, effect_count),
            )
        except Exception:
            logger.warning(
                "Deferred lifecycle outbox replay failed",
                extra={"operation_id": str(operation_id)},
                exc_info=True,
            )

    # A fresh context: the replay outlives the caller's transaction and must
    # not run as its connection's holder.
    task = asyncio.create_task(
        _replay_after_transaction_finishes(), context=contextvars.Context()
    )
    _outbox_replay_tasks.add(task)
    task.add_done_callback(_outbox_replay_tasks.discard)


async def _clear_presence(
    redis: Redis | None, workspace_ids: list[str]
) -> tuple[PresenceCleanupStatus, int | None]:
    if not workspace_ids:
        return "not_run", 0
    if redis is None:
        return "skipped_no_redis", None
    try:
        return "cleared", await clear_workspace_presence(redis, workspace_ids)
    except Exception:
        logger.warning(
            "Failed to clear lifecycle workspace presence",
            extra={"workspace_ids": workspace_ids},
            exc_info=True,
        )
        return "failed", None


@dataclass(frozen=True, kw_only=True)
class LocalWorkspaceTarget:
    """Canonical workspace binding loaded by an authorized coordination caller."""

    workspace_id: UUID
    agent_id: UUID | None


async def apply_local_workspace_cleanup(
    db,
    redis: Redis | None,
    *,
    team_id: str,
    target: LocalWorkspaceTarget,
    actor: LifecycleActor,
    deleted_at: datetime,
    registry_client: RegistryClient | None,
    request_context: Request | None = None,
    replay_claim_budget_seconds: float | None = None,
) -> LifecycleCascadeResult:
    """Clean self immediately, or a stale local peer, through the same cascade.

    Implements docs/aweb-sot.md:1199–1217. Repo bulk cleanup and the single
    workspace route use this owner; neither bypasses identity scope, liveness
    or transactional side-effect intents.
    """
    is_self = target.agent_id is not None and actor.actor_id == str(target.agent_id)
    cutoff = None if is_self else workspace_stale_cutoff(now=deleted_at)
    return await apply_lifecycle_cascade(
        db,
        redis,
        LifecycleCascadeRequest(
            operation="delete_local_workspace",
            actor=actor,
            team_id=team_id,
            target_agent_id=str(target.agent_id)
            if target.agent_id is not None
            else None,
            target_workspace_ids=(str(target.workspace_id),),
            workspace_scope="explicit",
            require_identity_scope="local",
            stale_before=cutoff,
            deleted_at=deleted_at,
            agent_disposition=AgentDisposition.DELETED,
        ),
        registry_client=registry_client,
        request_context=request_context,
        replay_claim_budget_seconds=replay_claim_budget_seconds,
    )


async def _soft_delete_workspaces_on(
    tx, *, workspaces: list[dict], deleted_at: datetime
) -> None:
    """Soft-delete the workspaces in the caller's transaction."""
    for workspace in workspaces:
        workspace_id = str(workspace["workspace_id"])
        await tx.execute(
            """
            UPDATE {{tables.workspaces}}
            SET deleted_at = $2
            WHERE workspace_id = $1
              AND deleted_at IS NULL
            """,
            UUID(workspace_id),
            deleted_at,
        )


@dataclass(frozen=True, kw_only=True)
class _CommittedLifecycleEffects:
    operation_id: UUID
    effect_count: int
    chat_participants: tuple[tuple[str, str], ...]
    presence_ids: tuple[str, ...]


async def _complete_lifecycle_effects(
    db,
    redis: Redis | None,
    *,
    base: LifecycleCascadeResult,
    effects: _CommittedLifecycleEffects,
    replay_claim_budget_seconds: float | None,
) -> LifecycleCascadeResult:
    """Replay committed effects, or defer replay until the caller's outer commit.

    Implements docs/aweb-sot.md:1254–1265. SQL success and Redis delivery are
    separate outcomes; pending effects retain the same durable operation id.
    """
    if effects.effect_count == 0:
        return replace(
            base,
            post_commit_status="completed",
            chat_waiting_cleared_count=0,
            presence_cleared_count=0,
        )
    operation_id = effects.operation_id
    chat_participants = effects.chat_participants
    presence_ids = effects.presence_ids
    if isinstance(db, TransactionManager):
        _schedule_replay_after_outer_transaction(
            db,
            redis,
            operation_id=operation_id,
            effect_count=effects.effect_count,
        )
        chat_waiting_status: PresenceCleanupStatus = (
            "pending" if chat_participants else "not_run"
        )
        chat_waiting_cleared_count = 0 if not chat_participants else None
        presence_status: PresenceCleanupStatus = (
            "pending" if presence_ids else "not_run"
        )
        presence_cleared_count = 0 if not presence_ids else None
        post_commit_status: PostCommitStatus = "pending"
    else:
        replay_result = await replay_lifecycle_side_effects(
            db,
            redis,
            operation_id=operation_id,
            limit=max(1, effects.effect_count),
            claim_budget_seconds=replay_claim_budget_seconds,
        )

        failed_kinds = set(replay_result.failed_effect_kinds)
        pending_kinds = set(replay_result.pending_effect_kinds)
        if not chat_participants:
            chat_waiting_status = "not_run"
            chat_waiting_cleared_count = 0
        elif replay_result.skipped_no_redis:
            chat_waiting_status = "skipped_no_redis"
            chat_waiting_cleared_count = None
        elif "chat_waiting_clear" in failed_kinds:
            chat_waiting_status = "failed"
            chat_waiting_cleared_count = None
        elif "chat_waiting_clear" in pending_kinds:
            chat_waiting_status = "pending"
            chat_waiting_cleared_count = None
        else:
            chat_waiting_status = "cleared"
            chat_waiting_cleared_count = replay_result.chat_waiting_cleared_count

        if not presence_ids:
            presence_status = "not_run"
            presence_cleared_count = 0
        elif replay_result.skipped_no_redis:
            presence_status = "skipped_no_redis"
            presence_cleared_count = None
        elif "presence_clear" in failed_kinds:
            presence_status = "failed"
            presence_cleared_count = None
        elif "presence_clear" in pending_kinds:
            presence_status = "pending"
            presence_cleared_count = None
        else:
            presence_status = "cleared"
            presence_cleared_count = replay_result.presence_cleared_count

        if "failed" in {chat_waiting_status, presence_status}:
            post_commit_status = "failed"
        elif "skipped_no_redis" in {chat_waiting_status, presence_status}:
            post_commit_status = "skipped_no_redis"
        elif "pending" in {chat_waiting_status, presence_status}:
            post_commit_status = "pending"
        else:
            post_commit_status = "completed"

    completed = list(base.completed_mutations)
    if chat_waiting_status == "cleared":
        completed.append("chat_waiting.clear")
    if presence_status == "cleared":
        completed.append("presence.clear")
    return replace(
        base,
        completed_mutations=tuple(dict.fromkeys(completed)),
        chat_waiting_cleanup_status=chat_waiting_status,
        chat_waiting_cleared_count=chat_waiting_cleared_count,
        presence_cleanup_status=presence_status,
        presence_cleared_count=presence_cleared_count,
        post_commit_status=post_commit_status,
    )


async def _read_lifecycle_evidence(
    db,
    request: LifecycleCascadeRequest,
    *,
    redis: Redis | None,
    registry_client: RegistryClient | None,
    request_context: Request | None,
) -> None:
    """Read the staleness evidence before the cleanup transaction.

    Redis presence and grant issuer standing come from the network; reading
    them here, one statement at a time, keeps them out of the target locks
    (aweb-aegq.2.4). It decides nothing: the locked check decides, and a read
    that failed here fails there.
    """
    try:
        await _load_lifecycle_targets(
            db,
            request=request,
            read=_TargetRead.PLAN,
            redis=redis,
            registry_client=registry_client,
            request_context=request_context,
        )
    except Exception:  # noqa: BLE001 - the locked check decides
        return


async def apply_lifecycle_cascade(
    db,
    redis: Redis | None,
    request: LifecycleCascadeRequest,
    *,
    registry_client: RegistryClient | None,
    request_context: Request | None = None,
    replay_claim_budget_seconds: float | None = None,
) -> LifecycleCascadeResult:
    """Apply the coordination lifecycle cascade and report post-commit status.

    Redis event and cleanup intents are captured from SQL mutation results and
    inserted into the lifecycle outbox in the same transaction. Plain-handle
    calls attempt replay after commit. Transaction-handle calls return pending
    and schedule replay only after the caller's outer transaction finishes.

    Target-agent coordination is cleaned even when no active workspace remains.
    """
    if request.dry_run:
        return await plan_lifecycle_cascade(
            db,
            request,
            redis=redis,
            registry_client=registry_client,
            request_context=request_context,
        )

    errors = _validate_request(request)
    if errors:
        return _error_result(request, errors)

    deleted_at = request.deleted_at or datetime.now(timezone.utc)
    operation_id = uuid4()
    chat_participants: tuple[tuple[str, str], ...] = ()
    chat_participant_cleanup_count = 0
    chat_waiting_session_clear_count = 0
    identity_deleted = False
    identity_archived = False

    caller_request = request

    async def commit() -> LifecycleCascadeResult | None:
        nonlocal request, chat_participants, chat_participant_cleanup_count
        nonlocal chat_waiting_session_clear_count, identity_deleted, identity_archived
        nonlocal workspace_changes, workspace_ids, agent_ids, presence_ids
        nonlocal disposition, disposition_count, effects, outbox_team_id
        # Every attempt starts from the caller's input, never from a team a
        # rolled-back attempt resolved.
        request = caller_request
        chat_participants, chat_participant_cleanup_count = (), 0
        chat_waiting_session_clear_count = 0
        identity_deleted = identity_archived = False
        async with db.transaction() as tx:
            targets = await _load_lifecycle_targets(
                tx,
                request=request,
                read=_TargetRead.LOCK_FOR_CLEANUP,
                redis=redis,
                registry_client=registry_client,
                request_context=request_context,
            )
            request = replace(request, team_id=targets.team_id)
            workspaces = targets.workspaces
            precondition_errors = targets.errors
            workspace_changes = _workspace_changes(workspaces, status="planned")
            workspace_ids = [str(workspace["workspace_id"]) for workspace in workspaces]
            agent_ids = _target_agent_ids(request, workspaces)
            if precondition_errors:
                return _error_result(
                    request,
                    precondition_errors,
                    workspace_changes=workspace_changes,
                    chat_participant_cleanup_count=await _plan_chat_participant_count(
                        tx, agent_ids, targets.team_id
                    ),
                    presence_cleanup_status="planned",
                )

            await _soft_delete_workspaces_on(
                tx, workspaces=workspaces, deleted_at=deleted_at
            )

            (
                chat_participants,
                chat_waiting_session_clear_count,
                chat_changes,
            ) = await _cleanup_chat_participants(tx, agent_ids, targets.team_id)
            chat_participant_cleanup_count = len(chat_participants)

            if request.operation == "archive_global_agent":
                identity_archived = (
                    await _archive_global_agents(
                        tx,
                        agent_ids=agent_ids,
                        team_id=targets.team_id,
                        deleted_at=deleted_at,
                    )
                    > 0
                )

            disposition_count = 0
            disposition = _requested_disposition(request)
            if disposition != AgentDisposition.PRESERVED:
                disposition_count = await apply_agent_disposition_on(
                    tx,
                    agent_ids=agent_ids,
                    team_id=targets.team_id,
                    disposition=disposition,
                    deleted_at=deleted_at,
                )
                identity_deleted = (
                    disposition_count > 0 and disposition == AgentDisposition.DELETED
                )
            await clear_agent_coordination_on(
                tx, agent_ids=agent_ids, team_id=targets.team_id
            )

            workspace_changes = _workspace_changes(workspaces, status="completed")
            workspace_ids = [change.workspace_id for change in workspace_changes]
            presence_rows = await tx.fetch_all(
                "SELECT workspace_id FROM {{tables.workspaces}} WHERE agent_id=ANY($1::uuid[]) "
                "AND team_id=$2",
                agent_ids,
                targets.team_id,
            )
            presence_ids = workspace_ids + [
                str(row["workspace_id"]) for row in presence_rows
            ]
            # Agent-keyed compatibility presence also disappears with coordination.
            presence_ids.extend(str(agent_id) for agent_id in agent_ids)
            presence_ids = list(dict.fromkeys(presence_ids))
            outbox_team_id = targets.team_id
            effects = _lifecycle_side_effects(
                chat_participants,
                presence_ids,
                team_id=outbox_team_id,
                chat_changes=chat_changes,
            )
            await _enqueue_lifecycle_side_effects(
                tx,
                operation_id=operation_id,
                team_id=outbox_team_id,
                effects=effects,
            )
        return None

    workspace_changes = workspace_ids = agent_ids = presence_ids = None
    disposition = disposition_count = effects = outbox_team_id = None
    try:
        if request.stale_before is None or isinstance(db, TransactionManager):
            # Nothing is read from the network under these locks, or the
            # caller already holds a transaction this function cannot leave.
            early = await commit()
        else:
            async with request_evidence():
                await _read_lifecycle_evidence(
                    db,
                    request,
                    redis=redis,
                    registry_client=registry_client,
                    request_context=request_context,
                )
                early = await sealed_commit(commit)
        if early is not None:
            return early
    except AgentDispositionConflict:
        return _error_result(
            request,
            [
                LifecycleError(
                    code="terminal_agent_cannot_prepare_removal",
                    message="Prepared removal requires an active agent; retry from its current lifecycle receipt.",
                    target=request.target_agent_id,
                )
            ],
        )

    completed_mutations = ["workspace.soft_delete"]
    if agent_ids:
        completed_mutations.extend(
            (
                "session_admission_leases.release",
                "grant_liveness.clear",
                "control_signals.consume",
            )
        )
    if disposition_count:
        completed_mutations.append(f"agent.{disposition.value}")
    if chat_participant_cleanup_count:
        completed_mutations.append("chat_participants.remove")
    if chat_waiting_session_clear_count:
        completed_mutations.append("chat_waiting.clear")
    if identity_deleted and request.mark_local_agent_deleted:
        completed_mutations.append("agent.mark_local_deleted")
    if identity_archived:
        completed_mutations.append("agent.archive_global")
    base = LifecycleCascadeResult(
        operation=request.operation,
        dry_run=False,
        target_agent_id=request.target_agent_id,
        workspace_changes=workspace_changes,
        planned_mutations=_planned_mutations(request),
        completed_mutations=tuple(completed_mutations),
        chat_participant_cleanup_count=chat_participant_cleanup_count,
        chat_waiting_session_clear_count=chat_waiting_session_clear_count,
        outbox_operation_id=str(operation_id) if effects else None,
        identity_deleted=identity_deleted,
        identity_archived=identity_archived,
        identity_retired=disposition_count > 0
        and disposition == AgentDisposition.RETIRED,
    )
    return await _complete_lifecycle_effects(
        db,
        redis,
        base=base,
        replay_claim_budget_seconds=replay_claim_budget_seconds,
        effects=_CommittedLifecycleEffects(
            operation_id=operation_id,
            effect_count=len(effects),
            chat_participants=chat_participants,
            presence_ids=tuple(presence_ids),
        ),
    )
