"""When each team is next looked at for who is online (docs/aweb-sot.md).

One Redis sorted set, a team scored by that time. A team with nobody online is
not in it, so a tick costs the teams that are due and not the teams there are.
Who is online is not decided here: a due team is judged by its activity.
"""

from __future__ import annotations

import hashlib
import logging
import time

from redis.asyncio import Redis
from redis.exceptions import RedisError

from .config import get_presence_ttl_seconds

logger = logging.getLogger(__name__)

_DUE = "presence-due"
# Set while every team that may have somebody online is in the set. A Redis
# that lost its data, or an earlier version's, has it not.
_COMPLETE = "presence-due:complete"
# How long a team that a process took is left to it, should the process die.
_TAKEN_SECONDS = 60
# What the service is not told, as a certificate revoked at its registry, shows
# in a team with somebody online at the latest after this.
LOOK_AT_LEAST_EVERY_SECONDS = 300


def presence_snapshot_key(team_id: str) -> str:
    return "presence-transitions:" + hashlib.sha256(team_id.encode()).hexdigest()


# A look under way has read the activity already, perhaps before this one was
# written: such a team, whose time lies within the taken window, is due again.
_NOTE = """
local online = false
local snapshot = redis.call('GET', KEYS[2])
if snapshot and ARGV[2] ~= '' then
    local ok, state = pcall(cjson.decode, snapshot)
    if ok and type(state) == 'table' and type(state.online_aliases) == 'table' then
        for _, alias in ipairs(state.online_aliases) do
            if alias == ARGV[2] then online = true end
        end
    end
end
local now, look, taken = tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5])
local at = tonumber(redis.call('ZSCORE', KEYS[1], ARGV[1]) or nil)
if online and not at then
    redis.call('ZADD', KEYS[1], look, ARGV[1])
elseif not at or ((not online or at <= taken) and at > now) then
    redis.call('ZADD', KEYS[1], now, ARGV[1])
end
return 1
"""

_TAKE = """
local at = redis.call('ZSCORE', KEYS[1], ARGV[1])
if not at or tonumber(at) > tonumber(ARGV[2]) then
    return 0
end
redis.call('ZADD', KEYS[1], ARGV[3], ARGV[1])
return 1
"""

# Only while the team is still as this process took it: a note made during the
# look keeps the team due.
_SETTLE = """
if redis.call('ZSCORE', KEYS[1], ARGV[1]) ~= ARGV[2] then
    return 0
end
if ARGV[3] == '' then
    redis.call('ZREM', KEYS[1], ARGV[1])
else
    redis.call('ZADD', KEYS[1], ARGV[3], ARGV[1])
end
return 1
"""


async def note_presence(redis: Redis | None, *, team_id: str, alias: str = "") -> None:
    """Have the team looked at because alias was active, or, with no alias,
    because somebody may have gone. An alias that the last look found online
    changes nothing before its time runs out.

    What it follows is already stored, so a failure is logged and not raised:
    the next heartbeat notes it again.
    """
    if redis is None or not team_id:
        return
    now = int(time.time())
    look = now + min(get_presence_ttl_seconds(), LOOK_AT_LEAST_EVERY_SECONDS)
    try:
        await redis.eval(
            _NOTE,
            2,
            _DUE,
            presence_snapshot_key(team_id),
            team_id,
            alias,
            now,
            look,
            now + _TAKEN_SECONDS,
        )
    except RedisError:
        logger.warning(
            "Presence of a team was not noted",
            extra={"team_id": team_id},
            exc_info=True,
        )


async def note_every_team(redis: Redis, read_team_ids) -> None:
    """Once for a Redis that does not hold the set: every team is due."""
    if await redis.exists(_COMPLETE):
        return
    now = int(time.time())
    team_ids = await read_team_ids()
    for start in range(0, len(team_ids), 1000):
        await redis.zadd(
            _DUE, {team_id: now for team_id in team_ids[start : start + 1000]}, lt=True
        )
    await redis.set(_COMPLETE, "1")


async def due_teams(redis: Redis) -> list[str]:
    found = await redis.zrangebyscore(_DUE, "-inf", int(time.time()))
    return [team.decode() if isinstance(team, bytes) else team for team in found]


async def take_due_team(redis: Redis, team_id: str) -> int | None:
    """Take the team for one look, and return what settle_team is given; None
    when another process has it."""
    now = int(time.time())
    taken = now + _TAKEN_SECONDS
    return taken if await redis.eval(_TAKE, 1, _DUE, team_id, now, taken) else None


async def settle_team(
    redis: Redis, team_id: str, *, taken: int, look_at: float | None
) -> None:
    """End a look: the team's next time, or None when nobody is online."""
    await redis.eval(
        _SETTLE, 1, _DUE, team_id, taken, "" if look_at is None else int(look_at)
    )
