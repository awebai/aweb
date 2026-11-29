"""Key existing agent and workspace aliases with their stored name prefix.

Migration 062 adds name_prefix; live writers store extract_name_prefix(alias)
with the alias. Rows written before that, or by a writer that does not set it,
stay NULL, and their team's alias suggestion is unavailable until this keys
them. Keys are computed here by the same Python function, never in SQL.

Each batch keys rows that are still NULL, so a run can stop at any point and
the next run resumes. A row a live writer inserts meanwhile already carries its
key. When a pass leaves no NULL key in either table, the completion row is
written.
"""

from __future__ import annotations

from aweb.alias_allocator import extract_name_prefix

_TABLES = (("agents", "agent_id"), ("workspaces", "workspace_id"))


def unkeyed_batch_sql(table: str, key: str) -> str:
    """The next batch of unkeyed rows, deleted ones included, in key order.

    idx_*_unkeyed_name_prefix_rows serves it, so a late batch reads only rows
    still NULL, never the rows earlier batches keyed.
    """
    return (
        f"SELECT {key} AS id, alias FROM {{{{tables.{table}}}}}"
        f" WHERE name_prefix IS NULL ORDER BY {key} LIMIT $1"
    )


async def _unkeyed_count(db, table: str) -> int:
    return int(
        await db.fetch_val(
            f"SELECT count(*) FROM {{{{tables.{table}}}}} WHERE name_prefix IS NULL"
        )
    )


async def backfill_alias_prefixes(
    db, *, apply: bool, batch_size: int = 500, max_batches: int | None = None
) -> dict:
    """Report unkeyed rows per table; with apply, key them in bounded batches.

    max_batches bounds one run, so an operator can spread the work; the next
    run carries on from the rows still unkeyed.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    keyed = {table: 0 for table, _ in _TABLES}
    batches = 0
    if apply:
        for table, key in _TABLES:
            while max_batches is None or batches < max_batches:
                rows = await db.fetch_all(unkeyed_batch_sql(table, key), batch_size)
                if not rows:
                    break
                await db.execute(
                    f"UPDATE {{{{tables.{table}}}}} AS t SET name_prefix = data.prefix"
                    " FROM unnest($1::uuid[], $2::text[]) AS data(id, prefix)"
                    f" WHERE t.{key} = data.id AND t.name_prefix IS NULL",
                    [row["id"] for row in rows],
                    [extract_name_prefix(str(row["alias"])) for row in rows],
                )
                keyed[table] += len(rows)
                batches += 1
    remaining = {table: await _unkeyed_count(db, table) for table, _ in _TABLES}
    complete = not any(remaining.values())
    if apply and complete:
        await db.execute(
            "INSERT INTO {{tables.alias_prefix_backfill}} (id, completed_at)"
            " VALUES (1, NOW()) ON CONFLICT (id) DO NOTHING"
        )
    completed_at = await db.fetch_val(
        "SELECT completed_at FROM {{tables.alias_prefix_backfill}} WHERE id = 1"
    )
    return {
        "keyed": keyed,
        "remaining": remaining,
        "complete": complete,
        "completed_at": completed_at.isoformat() if completed_at else None,
    }
