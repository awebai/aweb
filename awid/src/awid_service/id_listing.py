"""The root's list of its domain's registered IDs (docs/id-certificates.md §4).

Newest first, by the registry's own times: an ``issued_at`` is the signer's
claim, which the holder of a stolen key can backdate.
"""

from __future__ import annotations

from datetime import datetime, timezone

from awid.pagination import encode_cursor, validate_pagination_params
from awid_service.id_tree_gate import wire_time

_COLUMNS = """
    c.certificate_id, c.id, c.kind, c.parent_kind, c.parent_id, c.issuer_key,
    c.registered_at, c.superseded_at, i.revoked_at, i.effective_from, i.revoked_by
"""

# Each order names the time and the key its page continues from.
ORDERS = {
    # Every certificate, superseded ones too: they show an ID that moved.
    "registered": (
        "registered_at",
        "certificate_id",
        f"""
        SELECT {_COLUMNS}
        FROM {{{{tables.id_certificates}}}} c
        JOIN {{{{tables.id_identities}}}} i ON i.id = c.id
        WHERE c.domain = $1
          AND ($2::timestamptz IS NULL OR (c.registered_at, c.certificate_id) < ($2, $3::text))
        ORDER BY c.registered_at DESC, c.certificate_id DESC
        LIMIT $4
        """,
    ),
    # Each revoked ID once, with its current certificate.
    "revoked": (
        "revoked_at",
        "id",
        f"""
        SELECT {_COLUMNS}
        FROM {{{{tables.id_identities}}}} i
        JOIN {{{{tables.id_certificates}}}} c ON c.id = i.id AND c.superseded_at IS NULL
        WHERE i.domain = $1 AND i.revoked_at IS NOT NULL
          AND ($2::timestamptz IS NULL OR (i.revoked_at, i.id) < ($2, $3::text))
        ORDER BY i.revoked_at DESC, i.id DESC
        LIMIT $4
        """,
    ),
    # The people whose current certificate the ID in $5 issued: they outlast it.
    "people": (
        "registered_at",
        "certificate_id",
        f"""
        SELECT {_COLUMNS}
        FROM {{{{tables.id_certificates}}}} c
        JOIN {{{{tables.id_identities}}}} i ON i.id = c.id
        WHERE c.domain = $1 AND c.parent_id = $5 AND c.parent_kind = 'identity'
          AND c.kind = 'human' AND c.superseded_at IS NULL
          AND ($2::timestamptz IS NULL OR (c.registered_at, c.certificate_id) < ($2, $3::text))
        ORDER BY c.registered_at DESC, c.certificate_id DESC
        LIMIT $4
        """,
    ),
}


def read_cursor(
    order: str, limit: int | None, cursor: str | None
) -> tuple[int, datetime | None, str | None]:
    """The page's size and where it continues; ValueError for a cursor of no such page."""
    size, state = validate_pagination_params(limit, cursor)
    if state is None:
        return size, None, None
    at, key = state.get("at"), state.get("key")
    if state.get("order") != order or type(at) is not str or type(key) is not str:
        raise ValueError("cursor belongs to another list")
    moment = datetime.strptime(at, "%Y-%m-%dT%H:%M:%S.%fZ")
    return size, moment.replace(tzinfo=timezone.utc), key


async def list_ids(
    db,
    *,
    domain: str,
    order: str,
    size: int,
    at: datetime | None,
    key: str | None,
    parent: str | None = None,
) -> dict:
    """One page of ``order``; ``parent`` is the ID that "people" asks about, and only it."""
    time_column, key_column, query = ORDERS[order]
    asked = () if parent is None else (parent,)
    rows = await db.fetch_all(query, domain, at, key, size + 1, *asked)
    page = rows[:size]
    next_cursor = None
    if len(rows) > size:
        last = page[-1]
        next_cursor = encode_cursor(
            {
                "order": order,
                "at": wire_time(last[time_column]),
                "key": last[key_column],
            }
        )
    return {"certificates": [_row(row) for row in page], "next_cursor": next_cursor}


def _row(row) -> dict:
    return {
        "certificate_id": row["certificate_id"],
        "id": row["id"],
        "kind": row["kind"],
        "parent": {"kind": row["parent_kind"], "id": row["parent_id"]},
        "issuer_key": row["issuer_key"],
        "registered_at": wire_time(row["registered_at"]),
        "superseded_at": row["superseded_at"] and wire_time(row["superseded_at"]),
        "revocation": row["revoked_at"]
        and {
            "revoked_at": wire_time(row["revoked_at"]),
            "effective_from": wire_time(row["effective_from"]),
            "revoked_by": row["revoked_by"],
        },
    }
