from __future__ import annotations

from collections.abc import Awaitable, Mapping
from dataclasses import dataclass
from datetime import datetime
from datetime import timezone as timezone_mod
from typing import Dict, List, Optional, cast

from redis.asyncio import Redis

from .presence_due import note_presence

DEFAULT_PRESENCE_TTL_SECONDS = 1800  # 30 minutes
_PRESENCE_PROJECTION_FIELDS = frozenset(
    {
        "program",
        "model",
        "human_name",
        "repo_id",
        "member_email",
        "status",
        "current_branch",
        "canonical_origin",
        "timezone",
    }
)


@dataclass(frozen=True)
class HostedHeartbeatPresence:
    """Already-loaded host fields for an exact workspace and canonical team."""

    workspace_id: str
    team_id: str
    projection: Mapping[str, str | None]


def _presence_key(workspace_id: str) -> str:
    """Presence key: one agent per workspace."""
    return f"presence:{workspace_id}"


def _presence_coordinates_key(workspace_id: str) -> str:
    """Durable cleanup coordinates that outlive the primary presence key."""
    return f"presence_coordinates:{workspace_id}"


async def update_agent_presence(
    redis: Redis,
    workspace_id: Optional[str] = None,
    alias: str = "",
    program: Optional[str] = None,
    model: Optional[str] = None,
    human_name: Optional[str] = None,
    team_id: Optional[str] = None,
    repo_id: Optional[str] = None,
    agent_id: Optional[str] = None,
    member_email: Optional[str] = None,
    status: Optional[str] = None,
    current_branch: Optional[str] = None,
    canonical_origin: Optional[str] = None,
    timezone: Optional[str] = None,
    ttl_seconds: int = DEFAULT_PRESENCE_TTL_SECONDS,
) -> str:
    """
    Upsert agent presence in Redis and return the ISO timestamp used.

    Args:
        workspace_id: UUID identifying the workspace.
        alias: Human-friendly workspace identifier for addressing.
        human_name: Name of the human who owns this workspace.
        team_id: Team address (for secondary index).
        repo_id: UUID of the repo (for secondary index).
        status: Preserved when omitted. A new record defaults to active.
        current_branch: Optional branch name.
        canonical_origin: Normalized repo origin (e.g. "github.com/org/repo").
        timezone: IANA timezone (e.g. "Europe/Madrid"). Preserved when None.
        ttl_seconds: How long until presence expires if not refreshed. Defaults to the configured heartbeat window at each serving caller.
    """
    workspace_id = workspace_id or agent_id
    if not workspace_id:
        raise ValueError("workspace_id or agent_id is required")

    now = datetime.now(timezone_mod.utc).isoformat()

    fields = {
        "workspace_id": workspace_id,
        "alias": alias,
        "team_id": team_id or "",
        "last_seen": now,
    }
    # None means this heartbeat did not carry the coordinate. An explicit
    # empty string still clears it; narrow heartbeats cannot erase richer ones.
    for name, value in {
        "human_name": human_name,
        "repo_id": repo_id,
        "member_email": member_email,
        "status": status,
        "program": program,
        "model": model,
        "current_branch": current_branch,
    }.items():
        if value is not None:
            fields[name] = value
    if canonical_origin is not None:
        fields["canonical_origin"] = canonical_origin
    if timezone is not None:
        fields["timezone"] = timezone

    await _store_presence_fields(
        redis,
        workspace_id=workspace_id,
        fields=fields,
        ttl_seconds=ttl_seconds,
    )

    return now


async def refresh_agent_presence(
    redis: Redis,
    *,
    workspace_id: str,
    team_id: str,
    alias: str,
    ttl_seconds: int = DEFAULT_PRESENCE_TTL_SECONDS,
    projection: Mapping[str, str | None] | None = None,
) -> dict[str, str]:
    """Refresh a verified workspace with known projection fields and return its merged hash."""
    supplied = projection if projection is not None else {}
    if supplied.keys() - _PRESENCE_PROJECTION_FIELDS:
        raise ValueError("Unknown field in the workspace presence projection")
    fields = {
        name: value
        for name, value in supplied.items()
        if value is not None and value != ""
    }
    fields.update(
        workspace_id=workspace_id,
        team_id=team_id,
        alias=alias,
        last_seen=datetime.now(timezone_mod.utc).isoformat(),
    )
    return await _store_presence_fields(
        redis, workspace_id=workspace_id, fields=fields, ttl_seconds=ttl_seconds
    )


_PRESENCE_INDEX_KEYS = """
local all_workspaces_index = 'idx:all_workspaces'

-- Match urllib.parse.quote(value, safe="") over UTF-8 bytes, including
-- preserved values read from Redis and values supplied by this writer.
local function key_component(value)
    return string.gsub(value, '([^A-Za-z0-9_%.~%-])', function(byte)
        return string.format('%%%02X', string.byte(byte))
    end)
end

local function presence_index_keys(team, alias, repo, branch)
    local sets = {all_workspaces_index}
    local alias_key = nil
    if team and team ~= '' then
        sets[#sets + 1] = 'idx:team_workspaces:' .. team
        alias_key = 'idx:alias:' .. key_component(team) .. ':' .. key_component(alias or '')
    end
    if repo and repo ~= '' then
        sets[#sets + 1] = 'idx:repo_workspaces:' .. repo
        if branch and branch ~= '' then
            sets[#sets + 1] = 'idx:branch_workspaces:' .. repo .. ':' .. key_component(branch)
        end
    end
    return sets, alias_key
end
"""

_STORE_PRESENCE = (
    _PRESENCE_INDEX_KEYS
    + """
local key, coordinates = KEYS[1], KEYS[2]
local workspace, ttl = ARGV[1], tonumber(ARGV[2])
local index_ttl = ttl * 2

redis.call('HSET', key, unpack(ARGV, 3))
redis.call('HSETNX', key, 'status', 'active')
local merged = redis.call('HGETALL', key)
local fields = {}
for i = 1, #merged, 2 do
    fields[merged[i]] = merged[i + 1]
end
redis.call('EXPIRE', key, ttl)

local sets, alias_key = presence_index_keys(fields.team_id, fields.alias, fields.repo_id, fields.current_branch)
for _, index in ipairs(sets) do
    redis.call('SADD', index, workspace)
    redis.call('EXPIRE', index, index_ttl)
    redis.call('HSET', coordinates, 'set:' .. index, '1')
end
if alias_key then
    redis.call('SET', alias_key, workspace, 'EX', index_ttl)
    redis.call('HSET', coordinates, 'alias:' .. alias_key, workspace)
end
redis.call('PERSIST', coordinates)
return merged
"""
)


async def _store_presence_fields(
    redis: Redis,
    *,
    workspace_id: str,
    fields: dict[str, str],
    ttl_seconds: int,
) -> dict[str, str]:
    """Commit one metadata generation and its current indices atomically."""
    arguments = [entry for item in fields.items() for entry in item]
    reply = await cast(
        Awaitable[list[str | bytes]],
        redis.eval(
            _STORE_PRESENCE,
            2,
            _presence_key(workspace_id),
            _presence_coordinates_key(workspace_id),
            workspace_id,
            ttl_seconds,
            *arguments,
        ),
    )
    values = [
        value.decode("utf-8") if isinstance(value, bytes) else value for value in reply
    ]
    await note_presence(redis, team_id=fields["team_id"], alias=fields["alias"])
    return dict(zip(values[::2], values[1::2], strict=True))


async def get_agent_presence(
    redis: Redis,
    workspace_id: str,
) -> Optional[Dict[str, str]]:
    """
    Fetch an agent's presence record from Redis.

    One agent per workspace architecture: workspace_id is the only key.

    Args:
        workspace_id: UUID identifying the workspace.
    """
    key = _presence_key(workspace_id)
    data: Dict[str, str] = await redis.hgetall(key)
    if not data:
        return None
    return data


async def list_agent_presences_by_workspace_ids(
    redis: Redis,
    workspace_ids: List[str],
    *,
    fields: tuple[str, ...] | None = None,
) -> List[Dict[str, str]]:
    """
    Fetch presence records for specific workspace IDs.

    This avoids scanning global indexes when callers already know which
    workspaces they need to enrich with presence. A projection avoids reading
    the full hashes when a caller only consumes named fields.
    """
    if not workspace_ids:
        return []

    pipe = redis.pipeline()
    if fields is None:
        for ws_id in workspace_ids:
            pipe.hgetall(_presence_key(ws_id))
        return [data for data in await pipe.execute() if data]

    hash_fields = list(fields)
    for ws_id in workspace_ids:
        pipe.hmget(_presence_key(ws_id), hash_fields)
    results = []
    for values in await pipe.execute():
        projected = {
            field: value
            for field, value in zip(hash_fields, values, strict=True)
            if value is not None
        }
        if projected:
            results.append(projected)
    return results


_CLEAR_PRESENCE = (
    _PRESENCE_INDEX_KEYS
    + """
local key, coordinates_key, workspace = KEYS[1], KEYS[2], ARGV[1]
local primary_existed = redis.call('exists', key)
local coordinates = redis.call('hgetall', coordinates_key)

local function clear_alias(alias_key, expected)
    if redis.call('get', alias_key) == expected then
        redis.call('del', alias_key)
    end
end

if #coordinates == 0 then
    if primary_existed == 0 then
        return 0
    end
    -- A pre-coordinate writer left a live primary hash. Read its exact
    -- indexed fields within this script so writers cannot race their cleanup.
    local fields = redis.call('hmget', key, 'team_id', 'alias', 'repo_id', 'current_branch')
    local sets, alias_key = presence_index_keys(unpack(fields))
    for _, index in ipairs(sets) do
        redis.call('srem', index, workspace)
    end
    if alias_key then
        clear_alias(alias_key, workspace)
    end
else
    -- The durable coordinates also cover older generations and expired primaries.
    for index = 1, #coordinates, 2 do
        local coordinate = coordinates[index]
        if string.sub(coordinate, 1, 4) == 'set:' then
            redis.call('srem', string.sub(coordinate, 5), workspace)
        elseif string.sub(coordinate, 1, 6) == 'alias:' then
            clear_alias(string.sub(coordinate, 7), coordinates[index + 1])
        end
    end
    -- Older recovery maps may omit the global index.
    redis.call('srem', all_workspaces_index, workspace)
end

-- Keep the cleanup evidence until all the index operations succeed.
redis.call('del', key, coordinates_key)
return primary_existed
"""
)


async def clear_workspace_presence(
    redis: Redis,
    workspace_ids: List[str],
) -> int:
    """
    Clear presence for a list of workspaces.

    Deletes presence keys and removes them from recorded secondary indexes.
    Used when soft-deleting repos or projects.

    Args:
        workspace_ids: List of workspace UUIDs to clear.

    Returns:
        Number of presence keys deleted.
    """
    deleted_count = 0
    for ws_id in workspace_ids:
        deleted_count += int(
            await redis.eval(
                _CLEAR_PRESENCE,
                2,
                _presence_key(ws_id),
                _presence_coordinates_key(ws_id),
                ws_id,
            )
        )
    return deleted_count
