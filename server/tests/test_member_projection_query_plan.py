"""Check selective member lookup plans on a product-built PostgreSQL world."""

import json
from uuid import UUID

import pytest

from aweb.application_state import application_registry_client
from aweb.member_team_key import read_member_projection
from messaging_actor_support import (
    admit_messaging_actor,
    archive_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
)
from test_dashboard_privacy import TEAM, privacy_stack
from awid.identity_observation import IdentityKind


def _agent_scans(plan):
    if plan.get("Relation Name") == "agents":
        yield plan
    for child in plan.get("Plans", []):
        yield from _agent_scans(child)


@pytest.mark.asyncio
async def test_member_projection_uses_key_and_team_in_both_plans(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(
        shared_test_pool, monkeypatch, aliases=(), admit_members=False
    ) as env:
        target = await admit_messaging_actor(
            env, alias="target", team_id=TEAM, kind=IdentityKind.AGENT
        )
        agent_ids = [UUID(target.agent_id)]
        registry = application_registry_client(env.app.state)

        async def archive(agent_id):
            await archive_messaging_actor(
                env.db,
                env.redis,
                team_id=TEAM,
                agent_id=agent_id,
                registry_client=registry,
            )

        for _ in range(2):
            await archive(agent_ids[-1])
            response = await env.client.post(
                "/v1/connect",
                content=b"{}",
                headers=messaging_actor_headers(target, body=b"{}"),
            )
            assert response.status_code == 200, response.text
            agent_ids.append(UUID(response.json()["agent_id"]))
        assert len(set(agent_ids)) == 3

        other_team = f"other-{TEAM}"
        await register_messaging_team(env, team_id=other_team)
        other = await admit_messaging_actor(
            env,
            alias="other",
            team_id=other_team,
            existing_identity=target,
            kind=IdentityKind.AGENT,
        )
        for number in range(96):
            await admit_messaging_actor(
                env,
                alias=f"neighbor-{number}",
                team_id=TEAM,
                local=True,
                kind=IdentityKind.AGENT,
            )

        db = env.db
        await db.execute("ANALYZE {{tables.agents}}")
        calls = []
        fetch_one = db.fetch_one

        async def record(query, *args):
            calls.append((query, args))
            return await fetch_one(query, *args)

        with monkeypatch.context() as observe:
            observe.setattr(db, "fetch_one", record)
            row = await read_member_projection(db, team_id=TEAM, did_key=target.did_key)
        assert row is not None and UUID(str(row["agent_id"])) == agent_ids[-1]
        [(query, args)] = calls
        async with db.transaction() as tx:
            # Use the same SSD page costs for both plan modes.
            await tx.execute("SET LOCAL random_page_cost = 1")
            await tx.execute("SET LOCAL plan_cache_mode = force_custom_plan")
            custom = await tx.fetch_one(  # nonliteral-call: EXPLAIN of the observed member SELECT
                "EXPLAIN (FORMAT JSON) " + query, *args
            )
            await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
            explain_prepared = await tx.fetch_value(
                "SELECT format('EXPLAIN (FORMAT JSON) EXECUTE member_projection(%L, %L)', "
                "$1::text, $2::text)",
                *args,
            )
            await tx.execute(  # nonliteral-call: PREPARE the observed member SELECT
                "PREPARE member_projection (text, text) AS " + query
            )
            try:
                generic = await tx.fetch_one(  # nonliteral-call: EXPLAIN EXECUTE of member_projection
                    explain_prepared
                )
            finally:
                await tx.execute("DEALLOCATE member_projection")

        row = await read_member_projection(
            db, team_id=other_team, did_key=target.did_key
        )
        assert row is not None and str(row["agent_id"]) == other.agent_id
        await archive(agent_ids[-1])
        row = await read_member_projection(db, team_id=TEAM, did_key=target.did_key)
        assert row is not None and UUID(str(row["agent_id"])) == agent_ids[-1]
        assert row["deleted_at"] is not None
        assert (
            await read_member_projection(
                db, team_id="absent:example.test", did_key=target.did_key
            )
            is None
        )

        plans = {
            "custom": json.loads(custom["QUERY PLAN"])[0]["Plan"],
            "generic": json.loads(generic["QUERY PLAN"])[0]["Plan"],
        }
        print(json.dumps(plans))
        problems = []
        for mode, plan in plans.items():
            scans = list(_agent_scans(plan))
            key_condition = "did_key = $1" if mode == "generic" else "did_key ="
            team_condition = "team_id = $2" if mode == "generic" else "team_id ="
            if any(scan["Node Type"] == "Seq Scan" for scan in scans) or not any(
                key_condition in scan.get("Index Cond", "")
                and team_condition in scan.get("Index Cond", "")
                for scan in scans
            ):
                problems.append(mode)
        assert not problems, f"Missing selective member index condition in {problems}"
