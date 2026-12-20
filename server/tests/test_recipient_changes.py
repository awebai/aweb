"""Recipient changes use a bounded keyset and the commit order of each key."""

import asyncio
from uuid import uuid4

import pytest

from aweb.recipient_changes import (
    ChangeTarget,
    append_change_targets,
    read_recipient_changes,
)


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
        """INSERT INTO {{tables.recipient_changes}}
               (recipient_key, seq, kind, item_id)
           SELECT $1, seq, 'mail', $2 FROM generate_series(1, $3::bigint) seq""",
        key,
        item,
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
            await db.execute(
                "DELETE FROM {{tables.recipient_changes}} WHERE recipient_key = $1 AND seq = 2",
                key,
            )
        page = await read_recipient_changes(db, {key: 1})
        assert page.reset
        assert page.heads == {key: 3}
        assert page.changes == ()
    assert not (await read_recipient_changes(db, {key: 3})).reset
