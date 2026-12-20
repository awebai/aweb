"""Recipient changes use a bounded keyset and the commit order of each key."""

import asyncio
import json
from uuid import uuid4

import pytest

from aweb.gc import delete_dead_rows
from aweb.recipient_changes import (
    CHANGE_PAGE_SIZE,
    CHANGE_RETENTION_DAYS,
    ChangeTarget,
    _READ_CHANGES,
    append_change_targets,
    read_recipient_changes,
)


def _rows_from_changes(node):
    rows = 0
    if node.get("Relation Name") == "recipient_changes":
        rows = node["Actual Loops"] * (
            node["Actual Rows"]
            + node.get("Rows Removed by Filter", 0)
            + node.get("Rows Removed by Index Recheck", 0)
        )
    return rows + sum(_rows_from_changes(child) for child in node.get("Plans", []))


@pytest.mark.asyncio
@pytest.mark.parametrize("history", [10, 100_000])
async def test_replay_reads_only_changes_after_the_cursor(aweb_cloud_db, history):
    db = aweb_cloud_db.aweb_db
    key = "did:did:key:recipient"
    item = uuid4()
    await db.execute(
        """INSERT INTO {{tables.recipient_change_heads}} (recipient_key, last_seq)
           VALUES ($1, $2)""",
        key,
        history,
    )
    await db.execute(
        """WITH history AS MATERIALIZED (
               SELECT seq, gen_random_uuid() AS id
               FROM generate_series(1, $2::bigint) seq
           ), stored AS (
               INSERT INTO {{tables.messages}}
                   (message_id, from_did, to_did, from_alias, to_alias, subject, body)
               SELECT id, 'did:key:sender', 'did:key:recipient',
                      'sender', 'recipient', 'subject', 'message'
               FROM history
               RETURNING message_id
           )
           INSERT INTO {{tables.recipient_changes}}
               (recipient_key, seq, kind, item_id)
           SELECT $1, seq, 'mail', id FROM history
           JOIN stored ON stored.message_id = history.id""",
        key,
        history,
    )
    async with db.transaction() as tx:
        await append_change_targets(tx, [ChangeTarget(key, "mail", item)])
        await append_change_targets(tx, [ChangeTarget(key, "mail", item)])
    page = await read_recipient_changes(db, {key: history})
    assert not page.reset
    assert [row.seq for row in page.changes] == [history + 1, history + 2]
    idle = await read_recipient_changes(db, {key: history + 2})
    assert not idle.reset
    assert idle.changes == ()
    for after, expected_rows in ((history, 2), (history + 2, 0)):
        plan = await db.fetch_value(
            "EXPLAIN (ANALYZE, FORMAT JSON) " + _READ_CHANGES,
            [key],
            [after],
            CHANGE_PAGE_SIZE,
            CHANGE_RETENTION_DAYS,
        )
        if isinstance(plan, str):
            plan = json.loads(plan)
        assert _rows_from_changes(plan[0]["Plan"]) == expected_rows


@pytest.mark.asyncio
async def test_replay_orders_commits_for_one_recipient(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    key = "agent:" + str(uuid4())
    blocked = asyncio.Event()
    first = uuid4()
    second = uuid4()

    async def write_second():
        async with db.transaction() as tx:
            blocked.set()
            await append_change_targets(tx, [ChangeTarget(key, "control", second)])

    async with db.transaction() as tx:
        await append_change_targets(tx, [ChangeTarget(key, "control", first)])
        task = asyncio.create_task(write_second())
        await asyncio.wait_for(blocked.wait(), 5)
        opening = await read_recipient_changes(db, {key: 0})
        assert opening.changes == ()
        assert not task.done()
    await asyncio.wait_for(task, 5)
    page = await read_recipient_changes(db, {key: 0})
    assert [(row.seq, row.item_id) for row in page.changes] == [(1, first), (2, second)]


@pytest.mark.asyncio
async def test_replay_resets_if_retention_removed_a_change(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    key = "did:did:key:recipient"
    async with db.transaction() as tx:
        for _ in range(3):
            await append_change_targets(tx, [ChangeTarget(key, "mail", uuid4())])
    await db.execute(
        """UPDATE {{tables.recipient_changes}} SET created_at = NOW() - INTERVAL '8 days'
           WHERE recipient_key = $1 AND seq = 2""",
        key,
    )
    for expired_row_still_present in (True, False):
        if not expired_row_still_present:
            report = await delete_dead_rows(db, apply=True, batch_size=1)
            assert report["tables"]["recipient_changes"]["deleted_rows"] == 1
        page = await read_recipient_changes(db, {key: 1})
        assert page.reset
        assert page.heads == {key: 3}
        assert page.changes == ()
    assert not (await read_recipient_changes(db, {key: 3})).reset
