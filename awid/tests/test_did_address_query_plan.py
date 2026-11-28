"""Exercise the public DID address route on a million PostgreSQL rows."""

import json

import pytest

from awid.did import did_from_public_key, generate_keypair, stable_id_from_public_key


def _address_scans(plan):
    if plan.get("Relation Name") == "public_addresses":
        yield plan
    for child in plan.get("Plans", []):
        yield from _address_scans(child)


@pytest.mark.asyncio
async def test_did_address_listing_uses_an_index_at_scale(
    awid_db_infra, client, monkeypatch
):
    db = awid_db_infra.get_manager("aweb")
    namespace_id = await db.fetch_value(
        """
        INSERT INTO {{tables.dns_namespaces}} (domain, verification_status)
        VALUES ('scale.example', 'verified') RETURNING namespace_id
        """
    )
    for first in range(1, 999_998, 20_000):
        last = min(first + 19_999, 999_997)
        await db.execute(
            """
            INSERT INTO {{tables.did_aw_mappings}} (did_aw, current_did_key)
            SELECT 'did:aw:' || md5(n::text), 'did:key:' || md5(n::text)
            FROM generate_series($1::integer, $2::integer) n
            """,
            first,
            last,
        )
        await db.execute(
            """
            INSERT INTO {{tables.public_addresses}} (namespace_id, name, did_aw)
            SELECT $1, 'agent-' || n, 'did:aw:' || md5(n::text)
            FROM generate_series($2::integer, $3::integer) n
            """,
            namespace_id,
            first,
            last,
        )

    _, public_key = generate_keypair()
    did_aw = stable_id_from_public_key(public_key)
    await db.execute(
        "INSERT INTO {{tables.did_aw_mappings}} (did_aw, current_did_key) VALUES ($1, $2)",
        did_aw,
        did_from_public_key(public_key),
    )
    await db.execute(
        """
        INSERT INTO {{tables.public_addresses}} (namespace_id, name, did_aw, deleted_at)
        VALUES ($1, 'alpha', $2, NULL), ($1, 'retired', $2, NOW()), ($1, 'zeta', $2, NULL)
        """,
        namespace_id,
        did_aw,
    )
    await db.execute("ANALYZE {{tables.public_addresses}}")
    await db.execute("ANALYZE {{tables.did_aw_mappings}}")
    assert (
        await db.fetch_value("SELECT count(*) FROM {{tables.public_addresses}}")
        == 1_000_000
    )

    calls = []
    fetch_all = db.fetch_all

    async def record(query, *args):
        if "FROM {{tables.public_addresses}} pa" in query:
            calls.append((query, args))
        return await fetch_all(query, *args)

    monkeypatch.setattr(db, "fetch_all", record)
    path = f"/v1/did/{did_aw}/addresses"
    response = await client.get(path, params={"limit": 1})
    assert response.status_code == 200
    first_page = response.json()
    assert [address["name"] for address in first_page["addresses"]] == ["alpha"]
    assert first_page["has_more"] and first_page["next_cursor"]
    response = await client.get(
        path, params={"limit": 1, "cursor": first_page["next_cursor"]}
    )
    assert response.status_code == 200
    second_page = response.json()
    assert [address["name"] for address in second_page["addresses"]] == ["zeta"]
    assert not second_page["has_more"]

    assert len(calls) == 2
    plans = {}
    for page, (query, args) in enumerate(calls, start=1):
        rows = await fetch_all(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + query, *args
        )
        plans[f"page_{page}"] = json.loads(rows[0]["QUERY PLAN"])

    # PostgreSQL's parent-delete trigger probes the referencing table with
    # FOR KEY SHARE and no soft-delete filter. EXPLAIN on DELETE reports
    # trigger timing but does not expose this nested scan.
    orphan = "did:aw:without-addresses"
    await db.execute(
        "INSERT INTO {{tables.did_aw_mappings}} (did_aw, current_did_key) VALUES ($1, $2)",
        orphan,
        "did:key:orphan",
    )
    rows = await fetch_all(
        """
        EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        SELECT 1 FROM ONLY {{tables.public_addresses}} pa
        WHERE $1 = pa.did_aw FOR KEY SHARE OF pa
        """,
        orphan,
    )
    plans["foreign_key_probe"] = json.loads(rows[0]["QUERY PLAN"])
    rows = await fetch_all(
        """
        EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        DELETE FROM {{tables.did_aw_mappings}} WHERE did_aw=$1
        """,
        orphan,
    )
    delete_plan = json.loads(rows[0]["QUERY PLAN"])
    [foreign_key_trigger] = [
        trigger
        for trigger in delete_plan[0]["Triggers"]
        if trigger["Constraint Name"] == "public_addresses_did_aw_fkey"
    ]
    assert foreign_key_trigger["Calls"] == 1
    assert not await db.fetch_value(
        "SELECT EXISTS (SELECT FROM {{tables.did_aw_mappings}} WHERE did_aw=$1)", orphan
    )

    print(json.dumps({**plans, "mapping_delete": delete_plan}))
    scans_by_query = {
        name: list(_address_scans(plan[0]["Plan"])) for name, plan in plans.items()
    }
    assert all(scans_by_query.values())
    sequential_scans = [
        name
        for name, scans in scans_by_query.items()
        if any(scan["Node Type"] == "Seq Scan" for scan in scans)
    ]
    assert not sequential_scans
