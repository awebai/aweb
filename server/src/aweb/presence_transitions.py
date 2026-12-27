"""Presence projections and atomic transitions, independent of stream readers.

Activity authority is workspace_activity (docs/aweb-sot.md, workspace lifecycle).
This owner publishes observations only; it never expires claims or grants.
"""

from __future__ import annotations

from aweb.member_team_key import current_member_sql

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime

import asyncpg
from awid.registry import RegistryClient
from redis.asyncio import Redis
from redis.exceptions import WatchError
from starlette.requests import Request

from aweb.events import TeamAgentOfflineEvent, TeamAgentOnlineEvent, queue_team_event
from aweb.grant_liveness import workspace_grant_liveness_join_sql
from aweb.grant_liveness_policy import GrantLivenessFailurePolicy
from aweb.config import get_presence_ttl_seconds
from aweb.human_kind import agent_listing_predicate_sql
from aweb.presence_due import (
    LOOK_AT_LEAST_EVERY_SECONDS,
    due_teams,
    note_every_team,
    presence_snapshot_key,
    settle_team,
    take_due_team,
)
from aweb.workspace_activity import workspace_activity_by_id
from aweb.request_evidence import request_evidence

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PresenceReconciliationResult:
    teams_observed: int
    teams_changed: int
    events_published: int


@dataclass(frozen=True)
class PresenceReconciliationFailure:
    team_id: str
    error: Exception


class PresenceReconciliationError(RuntimeError):
    """Some teams could not be observed/published; healthy teams still progress."""

    def __init__(self, failures: tuple[PresenceReconciliationFailure, ...]):
        self.failures = failures
        super().__init__(
            f"Presence reconciliation incomplete for {len(failures)} team(s)"
        )


async def team_online_aliases(
    db,
    redis: Redis | None,
    *,
    team_id: str,
    registry_client: RegistryClient,
    failure_policy: GrantLivenessFailurePolicy,
    request: Request | None = None,
) -> list[str]:
    """The aliases of the team that are online now."""
    return sorted(
        await _team_online(
            db,
            redis,
            team_id=team_id,
            registry_client=registry_client,
            failure_policy=failure_policy,
            request=request,
        )
    )


async def _team_online(
    db,
    redis: Redis | None,
    *,
    team_id: str,
    registry_client: RegistryClient,
    failure_policy: GrantLivenessFailurePolicy,
    request: Request | None = None,
) -> dict[str, datetime]:
    """Who is online, each with when they were last seen, by the same
    root/Redis/valid-grant activity used by lifecycle and displays."""
    rows = await db.fetch_all(
        f"""
        SELECT w.workspace_id, w.team_id, w.agent_id, w.last_seen_at, a.alias,
               grant_liveness.*
        FROM {{{{tables.workspaces}}}} w
        JOIN {{{{tables.agents}}}} a ON a.agent_id=w.agent_id AND a.team_id=w.team_id
        {workspace_grant_liveness_join_sql(workspace="w", ttl_seconds_parameter="$2")}
        WHERE w.team_id=$1 AND w.deleted_at IS NULL
          AND {current_member_sql("a")}
          AND {agent_listing_predicate_sql("a")}
        ORDER BY w.workspace_id, grant_liveness.grant_liveness_last_seen_at DESC,
                 grant_liveness.grant_liveness_grant_id
        """,
        team_id,
        get_presence_ttl_seconds(),
    )
    activity = await workspace_activity_by_id(
        db,
        redis,
        workspace_ids=[str(row["workspace_id"]) for row in rows],
        workspace_rows=rows,
        presence_display_fields=(),
        registry_client=registry_client,
        failure_policy=failure_policy,
        request=request,
    )
    now = datetime.now(UTC)
    online: dict[str, datetime] = {}
    for row in rows:
        observed = activity.get(str(row["workspace_id"]))
        if observed is not None and observed.is_online(now=now):
            seen = observed.last_seen_at
            assert seen is not None  # is_online compares it.
            online[row["alias"]] = max(seen, online.get(row["alias"], seen))
    return online


def _snapshot(raw: str | bytes | None) -> tuple[datetime | None, set[str]]:
    if raw is None:
        return None, set()
    state = json.loads(raw)
    if not isinstance(state, dict) or set(state) != {"observed_at", "online_aliases"}:
        raise ValueError("Malformed presence transition snapshot")
    aliases = state["online_aliases"]
    if not isinstance(aliases, list) or any(
        not isinstance(alias, str) or not alias for alias in aliases
    ):
        raise ValueError("Malformed presence transition aliases")
    observed_at = datetime.fromisoformat(state["observed_at"])
    if observed_at.tzinfo is None:
        raise ValueError("Presence transition time lacks timezone")
    return observed_at, set(aliases)


async def _publish_transition(
    redis: Redis,
    *,
    team_id: str,
    aliases: list[str],
    observed_at: datetime,
) -> int:
    # One small snapshot per registered team. Do not expire the ordering witness:
    # an older in-flight observer must never resurrect a removed alias.
    key = presence_snapshot_key(team_id)
    state = json.dumps(
        {"observed_at": observed_at.isoformat(), "online_aliases": aliases}
    )
    for _ in range(4):
        async with redis.pipeline(transaction=True) as pipeline:
            try:
                await pipeline.watch(key)
                previous_at, previous = _snapshot(await pipeline.get(key))
                if previous_at is not None and previous_at >= observed_at:
                    return 0
                current = set(aliases)
                events = [
                    TeamAgentOnlineEvent(team_id=team_id, alias=alias)
                    for alias in sorted(current - previous)
                ] + [
                    TeamAgentOfflineEvent(team_id=team_id, alias=alias)
                    for alias in sorted(previous - current)
                ]
                pipeline.multi()
                pipeline.set(key, state)
                for event in events:
                    queue_team_event(pipeline, event)
                await pipeline.execute()
                return len(events)
            except WatchError:
                continue
    raise RuntimeError("Presence transition contention did not converge")


async def _connection_usable(db) -> bool:
    try:
        await db.fetch_value("SELECT 1")
    except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError):
        return False
    return True


async def reconcile_presence(
    db_infra,
    redis: Redis,
    *,
    registry_client: RegistryClient,
) -> PresenceReconciliationResult:
    """Observe the teams that are due (aweb.presence_due), atomically recording
    each transition with publication.

    Called by native/HOST maintenance, never by viewers. Unknown
    grant authority cannot manufacture offline transitions. Failed teams retain
    their prior snapshot and stay due; after other teams are attempted an
    explicit error is raised. A result counts queued publications, not subscriber delivery.
    """
    db = db_infra.get_manager("aweb")

    async def every_team() -> list[str]:
        rows = await db.fetch_all("SELECT team_id FROM {{tables.teams}}")
        return [row["team_id"] for row in rows]

    await note_every_team(redis, every_team)
    observed = changed = published = 0
    failures = []
    for team_id in await due_teams(redis):
        taken = await take_due_team(redis, team_id)
        if taken is None:
            continue
        observed += 1
        observed_at = datetime.now(UTC)
        # Unless the look ends, the team is due again at once.
        look_at: float | None = observed_at.timestamp()
        try:

            async def observe(team_db, *, team_id=team_id):
                return await _team_online(
                    team_db,
                    redis,
                    team_id=team_id,
                    registry_client=registry_client,
                    failure_policy=GrantLivenessFailurePolicy.REQUIRE_KNOWN,
                )

            async def decide():
                async with db.transaction() as team_db:
                    return await observe(team_db)

            async with request_evidence() as evidence:
                await observe(db)
                online = await evidence.commit(decide)
            # The ordered Redis snapshot and its publications move atomically
            # after the team transaction, so repeated observations are safe.
            count = await _publish_transition(
                redis,
                team_id=team_id,
                aliases=sorted(online),
                observed_at=observed_at,
            )
            look_at = (
                observed_at.timestamp()
                + min(
                    LOOK_AT_LEAST_EVERY_SECONDS,
                    # Past the end of the window, when they are offline.
                    get_presence_ttl_seconds()
                    + 1
                    - (observed_at - min(online.values())).total_seconds(),
                )
                if online
                else None
            )
            changed += bool(count)
            published += count
        except Exception as exc:
            logger.error(
                "Presence reconciliation failed for %s: %s",
                team_id,
                type(exc).__name__,
                exc_info=True,
            )
            failures.append(PresenceReconciliationFailure(team_id, exc))
            if not await _connection_usable(db):
                # The database is unavailable; the next sweep retries.
                raise
        finally:
            await settle_team(redis, team_id, taken=taken, look_at=look_at)
    if failures:
        raise PresenceReconciliationError(tuple(failures))
    return PresenceReconciliationResult(observed, changed, published)
