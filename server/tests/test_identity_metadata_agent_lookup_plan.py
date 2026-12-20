"""Looking up a mutation's actors by agent_id can be answered by agents_pkey (aweb-aegq.4.2).

Every send by a local sender runs this lookup (mutation_hooks.py). Its cost
must grow with the number of actors asked for, not with every agent the
server holds: the primary key has to be able to answer it.
"""

import json
from types import SimpleNamespace

import pytest

from aweb.identity_metadata import lookup_identity_metadata_by_agent_id
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import TEAM, privacy_stack


def nodes(plan):
    yield plan
    for child in plan.get("Plans", []):
        yield from nodes(child)


async def lookup_query(agent_ids):
    captured = []

    async def capture(query, *args):
        captured.append((query, args))
        return []

    await lookup_identity_metadata_by_agent_id(
        SimpleNamespace(fetch_all=capture), agent_ids
    )
    return captured[0]


@pytest.mark.asyncio
async def test_actor_lookup_can_use_the_agents_primary_key(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        actor = await admit_messaging_actor(
            env, alias="actor", team_id=TEAM, local=True
        )
        for number in range(48):
            await admit_messaging_actor(
                env, alias=f"neighbor-{number}", team_id=TEAM, local=True
            )
        db = env.db
        await db.execute("ANALYZE {{tables.agents}}")

        found = await lookup_identity_metadata_by_agent_id(
            db, [actor.agent_id, "not-a-uuid"]
        )
        assert found[actor.agent_id]["current_did"] == actor.did_key

        query, args = await lookup_query([actor.agent_id])
        async with db.transaction() as tx:
            # On a small table a scan can be cheapest. With scans priced out,
            # a plan that still scans agents is one the primary key cannot
            # answer, whatever the table's size.
            await tx.execute("SET LOCAL enable_seqscan = off")
            result = await tx.fetch_one(  # nonliteral-call: EXPLAIN of the exact query the function builds
                "EXPLAIN (ANALYZE, FORMAT JSON) " + query, *args
            )
        raw = result["QUERY PLAN"]
        plan = (json.loads(raw) if isinstance(raw, str) else raw)[0]["Plan"]
        print("PLAN", json.dumps(plan))
        scanned = [
            n
            for n in nodes(plan)
            if n.get("Node Type") == "Seq Scan" and n.get("Relation Name") == "agents"
        ]
        assert not scanned, f"agents_pkey cannot answer the lookup: {json.dumps(plan)}"
        assert any(n.get("Index Name") == "agents_pkey" for n in nodes(plan)), plan
        assert plan["Actual Rows"] == 1
