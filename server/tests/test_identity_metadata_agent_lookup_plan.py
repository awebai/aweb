"""Looking up a mutation's actors by agent_id reads them by primary key (aweb-aegq.4.2).

Every send by a local sender runs this lookup (mutation_hooks.py). Its cost
must grow with the number of actors asked for, not with every agent the
server holds.
"""

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from aweb.identity_metadata import lookup_identity_metadata_by_agent_id
from member_rows import member_name_prefix

SERVER_AGENTS = 20_000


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
async def test_actor_lookup_reads_agents_by_primary_key(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    await db.execute("""INSERT INTO {{tables.teams}}
        (team_id, namespace, team_name, team_did_key)
        VALUES ('plan:example.test', 'example.test', 'plan', 'did:key:team')""")
    await db.execute(
        """INSERT INTO {{tables.agents}}
        (agent_id, team_id, did_key, alias, identity_scope, inbound_mode, name_prefix)
        SELECT md5('agent-' || n)::uuid, 'plan:example.test', 'did:key:agent-' || n,
               'agent-' || n, 'local', 'open', $1
        FROM generate_series(1, $2::int) n""",
        member_name_prefix("agent-1"),
        SERVER_AGENTS,
    )
    actor = uuid4()
    await db.execute(
        """INSERT INTO {{tables.agents}}
        (agent_id, team_id, did_key, alias, identity_scope, inbound_mode, name_prefix)
        VALUES ($1, 'plan:example.test', 'did:key:actor', 'actor', 'local', 'open', $2)""",
        actor,
        member_name_prefix("actor"),
    )
    await db.execute("ANALYZE {{tables.agents}}")

    found = await lookup_identity_metadata_by_agent_id(db, [str(actor), "not-a-uuid"])
    assert found == {str(actor): {"current_did": "did:key:actor"}}

    query, args = await lookup_query([str(actor)])
    result = await db.fetch_all("EXPLAIN (ANALYZE, FORMAT JSON) " + query, *args)
    raw = result[0]["QUERY PLAN"]
    plan = (json.loads(raw) if isinstance(raw, str) else raw)[0]["Plan"]
    print("PLAN", json.dumps(plan))
    scanned = [
        n
        for n in nodes(plan)
        if n.get("Node Type") == "Seq Scan" and n.get("Relation Name") == "agents"
    ]
    assert not scanned, f"the lookup scans every agent: {json.dumps(plan)}"
    assert plan["Actual Rows"] == 1
