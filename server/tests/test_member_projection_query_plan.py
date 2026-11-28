"""Exercise the certificate member lookup on a million PostgreSQL rows."""

import json

import pytest

from aweb.member_team_key import read_member_projection


def _agent_scans(plan):
    if plan.get("Relation Name") == "agents":
        yield plan
    for child in plan.get("Plans", []):
        yield from _agent_scans(child)


@pytest.mark.asyncio
async def test_member_projection_uses_an_index_at_scale(aweb_cloud_db, monkeypatch):
    db = aweb_cloud_db.aweb_db
    await db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        SELECT 'team-' || n, 'scale.example', 'team-' || n, 'did:key:team-' || n
        FROM generate_series(1, 100000) n
        """
    )
    for first in range(1, 999_997, 20_000):
        await db.execute(
            """
            INSERT INTO {{tables.agents}} (team_id, alias, did_key, deleted_at, inbound_mode)
            SELECT 'team-' || ((n - 1) / 10 + 1), 'agent-' || n,
                   'did:key:' || md5(n::text),
                   CASE WHEN n % 10 = 0 THEN NOW() END, 'open'
            FROM generate_series($1::integer, $2::integer) n
            """,
            first,
            min(first + 19_999, 999_996),
        )
    await db.execute(
        """
        INSERT INTO {{tables.agents}}
            (team_id, alias, did_key, created_at, deleted_at, inbound_mode)
        VALUES
            ('team-1', 'oldest', 'did:key:target', NOW() - interval '4 days', NOW(), 'open'),
            ('team-1', 'live', 'did:key:target', NOW() - interval '3 days', NULL, 'open'),
            ('team-1', 'newest', 'did:key:target', NOW() - interval '2 days', NOW(), 'open'),
            ('team-2', 'other-team', 'did:key:target', NOW() - interval '1 day', NULL, 'open')
        """
    )
    await db.execute("ANALYZE {{tables.agents}}")
    assert await db.fetch_value("SELECT count(*) FROM {{tables.agents}}") == 1_000_000

    calls = []
    fetch_one = db.fetch_one

    async def record(query, *args):
        calls.append((query, args))
        return await fetch_one(query, *args)

    monkeypatch.setattr(db, "fetch_one", record)
    row = await read_member_projection(db, team_id="team-1", did_key="did:key:target")
    assert row is not None and row["alias"] == "live"
    [(query, args)] = calls
    result = await fetch_one("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query, *args)
    plan = json.loads(result["QUERY PLAN"])
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        await tx.execute("PREPARE scale_member (text, text) AS " + query)
        try:
            result = await tx.fetch_one(
                "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                "EXECUTE scale_member('did:key:target', 'team-1')"
            )
        finally:
            await tx.execute("DEALLOCATE scale_member")
    generic_plan = json.loads(result["QUERY PLAN"])

    row = await read_member_projection(db, team_id="team-2", did_key="did:key:target")
    assert row is not None and row["alias"] == "other-team"
    await db.execute(
        "UPDATE {{tables.agents}} SET deleted_at=NOW() WHERE alias='live' AND team_id='team-1'"
    )
    row = await read_member_projection(db, team_id="team-1", did_key="did:key:target")
    assert (
        row is not None and row["alias"] == "newest" and row["deleted_at"] is not None
    )
    assert (
        await read_member_projection(db, team_id="team-3", did_key="did:key:target")
        is None
    )

    print(json.dumps({"custom": plan, "generic": generic_plan}))
    for name, evidence in (("custom", plan), ("generic", generic_plan)):
        scans = list(_agent_scans(evidence[0]["Plan"]))
        assert scans and all(scan["Node Type"] != "Seq Scan" for scan in scans), name
        assert any(
            "did_key" in scan.get("Index Cond", "")
            and "team_id" in scan.get("Index Cond", "")
            for scan in scans
        ), name
