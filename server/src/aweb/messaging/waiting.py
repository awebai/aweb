"""Chat SSE connection tracking via Redis sorted sets.

Tracks which agents have active SSE streams on a chat session. Uses
ZADD with timestamp scores for registration, ZSCORE for presence checks,
and ZREM for cleanup. User-facing helpers gracefully degrade when Redis is
unavailable; durable lifecycle delivery uses a strict unregister variant that
propagates Redis errors for retry.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta
from uuid import UUID

logger = logging.getLogger(__name__)

_WAITING_LEASE_SECONDS = 90

# Lua script for atomic stale-entry cleanup: only removes the member if
# its score is still below the cutoff (avoids TOCTOU race with concurrent refresh).
_STALE_CHECK_SCRIPT = """
local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
if not score then
    return -1
end
if tonumber(score) < tonumber(ARGV[2]) then
    redis.call('ZREM', KEYS[1], ARGV[1])
    return 0
end
return 1
"""


def _chat_waiting_key(session_id: str) -> str:
    return f"chat:waiting:{session_id}"


async def register_waiting(
    redis,
    session_id: str,
    agent_id: str,
    ttl_seconds: int = _WAITING_LEASE_SECONDS,
    *,
    deadline: datetime | None = None,
) -> None:
    """Register an agent as waiting (connected via SSE) on a session."""
    if redis is None:
        return

    registered_at = time.time()
    if deadline is not None and registered_at >= deadline.timestamp():
        return

    try:
        key = _chat_waiting_key(session_id)
        pipe = redis.pipeline()
        pipe.zadd(key, {agent_id: registered_at})
        pipe.expire(key, ttl_seconds)
        await pipe.execute()
    except Exception:
        logger.warning("Failed to register waiting for %s in %s", agent_id, session_id)


async def record_session_wait_horizon(
    db, redis, *, session_id: UUID, deadline: datetime
) -> None:
    """Record the latest expiry a Redis refresh before this deadline can reach."""
    if redis is None:
        return
    expires_at = deadline + timedelta(seconds=_WAITING_LEASE_SECONDS)
    await db.execute(
        """
        WITH participants AS MATERIALIZED (
            SELECT session_id, did FROM {{tables.chat_participant_state}}
            WHERE session_id = $1 ORDER BY did FOR NO KEY UPDATE
        )
        UPDATE {{tables.chat_participant_state}} ps
        SET listener_expires_at = GREATEST(ps.listener_expires_at, $2)
        FROM participants p
        WHERE ps.session_id = p.session_id AND ps.did = p.did
        """,
        session_id,
        expires_at,
    )


async def register_session_waiting(
    db, redis, *, session_id: UUID, participant_did: str, deadline: datetime
) -> None:
    """Record the horizon before Redis can expose a live wait."""
    await record_session_wait_horizon(
        db, redis, session_id=session_id, deadline=deadline
    )
    await register_waiting(redis, str(session_id), participant_did, deadline=deadline)


async def unregister_waiting_strict(
    redis,
    session_id: str,
    agent_id: str,
) -> None:
    """Unregister waiting state, propagating failure to durable callers."""
    if redis is None:
        return
    await redis.zrem(_chat_waiting_key(session_id), agent_id)


async def unregister_waiting(
    redis,
    session_id: str,
    agent_id: str,
) -> None:
    """Unregister an agent from a session (SSE disconnected)."""
    try:
        await unregister_waiting_strict(redis, session_id, agent_id)
    except Exception:
        logger.warning(
            "Failed to unregister waiting for %s in %s", agent_id, session_id
        )


async def get_waiting_agents(
    redis,
    session_id: str,
    agent_ids: list[str],
    max_age_seconds: int = _WAITING_LEASE_SECONDS,
) -> list[str]:
    """Return the subset of agent_ids that have active SSE connections."""
    if redis is None or not agent_ids:
        return []

    try:
        key = _chat_waiting_key(session_id)
        cutoff = time.time() - max_age_seconds

        pipe = redis.pipeline()
        for aid in agent_ids:
            pipe.zscore(key, aid)
        scores = await pipe.execute()

        waiting = []
        for aid, score in zip(agent_ids, scores):
            if score is not None and score >= cutoff:
                waiting.append(aid)

        return waiting
    except Exception:
        logger.warning("Failed to get waiting agents for %s", session_id)
        return []


async def get_waiting_agents_by_session(
    redis,
    session_agents: dict[str, list[str]],
    max_age_seconds: int = _WAITING_LEASE_SECONDS,
) -> dict[str, list[str]]:
    """Return active waiting agents for multiple sessions in one Redis pipeline."""
    if redis is None or not session_agents:
        return {}

    try:
        cutoff = time.time() - max_age_seconds
        pipe = redis.pipeline()
        ordered_pairs: list[tuple[str, str]] = []
        for session_id, agent_ids in session_agents.items():
            for aid in agent_ids:
                ordered_pairs.append((session_id, aid))
                pipe.zscore(_chat_waiting_key(session_id), aid)
        scores = await pipe.execute()

        waiting: dict[str, list[str]] = {
            session_id: [] for session_id in session_agents
        }
        for (session_id, aid), score in zip(ordered_pairs, scores):
            if score is not None and score >= cutoff:
                waiting.setdefault(session_id, []).append(aid)
        return waiting
    except Exception:
        logger.warning(
            "Failed to get waiting agents for %s sessions", len(session_agents)
        )
        return {session_id: [] for session_id in session_agents}
