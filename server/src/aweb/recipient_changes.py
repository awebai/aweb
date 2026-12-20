"""Transactional change positions for the existing content-free wake keys."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from uuid import UUID

from pgdbm import TransactionManager

from aweb.agent_wake import did_wake_key, record_sequence_wakes

CHANGE_PAGE_SIZE = 500
CHANGE_RETENTION_DAYS = 7
_MAX_SEQUENCE = (1 << 63) - 1

_APPEND_CHANGES = """
    WITH input AS (
        SELECT recipient_key, kind, item_id, conversation_id, team_id, actor_id,
               row_number() OVER (PARTITION BY recipient_key ORDER BY position) AS ordinal
        FROM unnest($1::text[], $2::text[], $3::uuid[], $4::uuid[], $5::text[], $6::uuid[])
             WITH ORDINALITY
             AS u(recipient_key, kind, item_id, conversation_id, team_id, actor_id, position)
    ), counts AS (
        SELECT recipient_key, count(*) AS added FROM input GROUP BY recipient_key
    ), heads AS (
        INSERT INTO {{tables.recipient_change_heads}} AS h (recipient_key, last_seq)
        SELECT recipient_key, added FROM counts ORDER BY recipient_key COLLATE "C"
        ON CONFLICT (recipient_key) DO UPDATE SET last_seq = h.last_seq + EXCLUDED.last_seq
        RETURNING recipient_key, last_seq
    )
    INSERT INTO {{tables.recipient_changes}}
        (recipient_key, seq, kind, item_id, conversation_id, team_id, actor_id)
    SELECT i.recipient_key, h.last_seq - c.added + i.ordinal, i.kind, i.item_id,
           i.conversation_id, i.team_id, i.actor_id
    FROM input i JOIN counts c USING (recipient_key) JOIN heads h USING (recipient_key)
    RETURNING recipient_key, seq, kind
"""

_READ_CHANGES = """
    SELECT requested.recipient_key, COALESCE(h.last_seq, 0) AS last_seq,
           c.seq, c.kind, c.item_id, c.conversation_id, c.team_id, c.actor_id,
           c.created_at < now() - make_interval(days => $4::int) AS expired
    FROM unnest($1::text[], $2::bigint[]) AS requested(recipient_key, after_seq)
    LEFT JOIN {{tables.recipient_change_heads}} h USING (recipient_key)
    LEFT JOIN LATERAL (
        SELECT seq, kind, item_id, conversation_id, team_id, actor_id, created_at
        FROM {{tables.recipient_changes}} c
        WHERE c.recipient_key = requested.recipient_key AND c.seq > requested.after_seq
        ORDER BY c.seq
        LIMIT $3
    ) c ON true
    ORDER BY requested.recipient_key, c.seq
"""


@dataclass(frozen=True)
class ChangeTarget:
    recipient_key: str
    kind: str
    item_id: UUID
    conversation_id: UUID | None = None
    team_id: str | None = None
    actor_id: UUID | None = None


@dataclass(frozen=True)
class RecipientChange:
    recipient_key: str
    seq: int
    kind: str
    item_id: UUID
    conversation_id: UUID | None
    team_id: str | None
    actor_id: UUID | None


@dataclass(frozen=True)
class ChangePage:
    heads: dict[str, int]
    changes: tuple[RecipientChange, ...] = ()
    reset: bool = False


@asynccontextmanager
async def change_transaction(db):
    """Use the caller's transaction when it already owns the mutation."""
    if isinstance(db, TransactionManager):
        yield db
    else:
        async with db.transaction() as tx:
            yield tx


def did_change_targets(
    dids: Iterable[str],
    kind: str,
    item_id: UUID,
    *,
    conversation_id: UUID | None = None,
    team_id: str | None = None,
) -> tuple[ChangeTarget, ...]:
    return tuple(
        ChangeTarget(did_wake_key(did), kind, item_id, conversation_id, team_id)
        for did in dict.fromkeys(dids)
        if did
    )


async def append_change_targets(tx, targets: Iterable[ChangeTarget]):
    """Append inside the mutation transaction, locking recipient heads in key order."""
    targets = tuple(targets)
    if not targets:
        return []
    rows = await tx.fetch_all(
        _APPEND_CHANGES,
        [target.recipient_key for target in targets],
        [target.kind for target in targets],
        [target.item_id for target in targets],
        [target.conversation_id for target in targets],
        [target.team_id for target in targets],
        [target.actor_id for target in targets],
    )
    record_sequence_wakes(rows)
    return rows


async def read_change_heads(db, keys: Iterable[str]) -> dict[str, int]:
    positions = dict.fromkeys(keys, 0)
    rows = await db.fetch_all(
        """SELECT recipient_key, last_seq FROM {{tables.recipient_change_heads}}
           WHERE recipient_key = ANY($1::text[])""",
        list(positions),
    )
    positions.update((row["recipient_key"], row["last_seq"]) for row in rows)
    return positions


async def wait_resume_after(db, positions: Mapping[str, int]) -> datetime:
    """Use the oldest retained cursor anchor as a conservative wait bound."""
    anchor = await db.fetch_value(
        """
        SELECT min(change.created_at)
        FROM unnest($1::text[], $2::bigint[]) AS position(recipient_key, seq)
        CROSS JOIN LATERAL (
            SELECT c.created_at FROM {{tables.recipient_changes}} c
            WHERE c.recipient_key = position.recipient_key AND c.seq = position.seq
            LIMIT 1
        ) change
        WHERE position.seq > 0
        """,
        list(positions),
        list(positions.values()),
    )
    # Old snapshots and empty journals have no anchor. The candidate read still
    # has its normal bound, and no such cursor can rule out a past wait.
    return anchor if anchor is not None else datetime.min.replace(tzinfo=timezone.utc)


async def read_recipient_changes(db, positions: Mapping[str, int]) -> ChangePage:
    """Each key gets one indexed range read from one committed snapshot."""
    rows = await db.fetch_all(
        _READ_CHANGES,
        list(positions),
        list(positions.values()),
        CHANGE_PAGE_SIZE,
        CHANGE_RETENTION_DAYS,
    )
    heads = {row["recipient_key"]: row["last_seq"] for row in rows}
    expected = dict(positions)
    changes: list[RecipientChange] = []
    for row in rows:
        key = row["recipient_key"]
        pos = expected[key]
        seq = row["seq"]
        if seq is None:
            if pos != heads[key]:
                return ChangePage(heads, reset=True)
            continue
        # This handles retention even if GC removed an interior sequence.
        if seq != pos + 1 or row["expired"]:
            return ChangePage(heads, reset=True)
        expected[key] = seq
        changes.append(
            RecipientChange(
                key,
                seq,
                row["kind"],
                row["item_id"],
                row["conversation_id"],
                row["team_id"],
                row["actor_id"],
            )
        )
    return ChangePage(heads, tuple(changes))


def encode_change_cursor(positions: Mapping[str, int]) -> str:
    encoded = json.dumps(positions, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(encoded).decode().rstrip("=")


def decode_change_cursor(cursor: str, keys: Iterable[str]) -> dict[str, int] | None:
    """A cursor names positions, never authority. The caller chooses every key."""
    if not cursor:
        return None
    try:
        raw = base64.b64decode(cursor + "=" * (-len(cursor) % 4), b"-_", validate=True)
        pairs = json.loads(raw, object_pairs_hook=list)
        positions = dict(pairs)
        if (
            not isinstance(pairs, list)
            or encode_change_cursor(positions) != cursor
            or positions.keys() != set(keys)
            or any(
                type(seq) is not int or not 0 <= seq <= _MAX_SEQUENCE
                for seq in positions.values()
            )
        ):
            return None
    except (binascii.Error, ValueError, TypeError):
        return None
    return positions
