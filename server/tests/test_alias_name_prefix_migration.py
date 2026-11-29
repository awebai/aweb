"""Alias name prefixes on rows written before migration 062 stored them.

A live alias without its stored name_prefix makes its team's suggestion
unavailable, never free, until `aweb backfill-alias-prefixes` keys it with the
one Python owner. These rows are pre-key historical states: no current writer
produces them.
"""

from uuid import uuid4

import pytest

from aweb.alias_prefix_backfill import backfill_alias_prefixes
from test_agents_suggest_alias_http import (  # noqa: F401
    _connect_members,
    _only_alice,
    _suggest,
    privacy_app,
)
from test_dashboard_privacy import TEAM


@pytest.mark.asyncio
async def test_suggest_alias_prefix_refuses_while_a_live_alias_is_unkeyed(
    privacy_app,
):
    env = privacy_app
    await _only_alice(env)
    # A row written without its stored prefix: its prefix is unknown, so no
    # candidate may be shown free until the backfill keys it.
    # unreachable-state: pre-062 agent alias without its stored name_prefix (migration 062)
    await env.db.execute(
        "INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, alias, inbound_mode)"
        " VALUES ($1, $2, 'did:key:zunkeyed', 'Bob-unkeyed', 'open')",
        uuid4(),
        TEAM,
    )

    refused = await _suggest(env, {"count": 2})

    assert refused.status_code == 503, refused.text
    assert refused.json()["detail"] == "alias_suggestion_unavailable"

    report = await backfill_alias_prefixes(env.db, apply=True)
    assert report["complete"] is True, report

    answered = await _suggest(env, {"count": 2})
    assert answered.status_code == 200, answered.text
    assert answered.json()["names"] == [{"name": "charlie"}, {"name": "dave"}]


@pytest.mark.asyncio
async def test_alias_prefix_backfill_resumes_and_keeps_concurrent_writes(
    privacy_app,
):
    env = privacy_app
    await _only_alice(env)
    for n in range(3):
        # unreachable-state: pre-062 agent alias without its stored name_prefix (migration 062)
        await env.db.execute(
            "INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, alias, inbound_mode)"
            " VALUES ($1, $2, $3, $4, 'open')",
            uuid4(),
            TEAM,
            f"did:key:zlegacy{n}",
            f"  Legacy-{n}x",
        )

    # An interrupted run keys one batch and reports the rest.
    first = await backfill_alias_prefixes(
        env.db, apply=True, batch_size=1, max_batches=1
    )
    assert first["keyed"]["agents"] == 1, first
    # Completeness is read from the rows, not from an earlier completion row.
    assert first["complete"] is False, first
    assert first["remaining"]["agents"] == 2, first

    # A live writer meanwhile stores its own key.
    await _connect_members(env, ["Grace-dev"])

    resumed = await backfill_alias_prefixes(env.db, apply=True, batch_size=1)
    assert resumed["complete"] is True, resumed
    assert resumed["completed_at"] is not None, resumed
    keys = {
        row["alias"]: row["name_prefix"]
        for row in await env.db.fetch_all(
            "SELECT alias, name_prefix FROM {{tables.agents}} WHERE team_id = $1",
            TEAM,
        )
    }
    assert keys["  Legacy-0x"] == "legacy"
    assert keys["Grace-dev"] == "grace"
    assert None not in keys.values(), keys
