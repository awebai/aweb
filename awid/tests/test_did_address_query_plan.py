"""Check selective registry address plans on a product-built PostgreSQL world."""

import json

import httpx
from nacl.signing import SigningKey
import pytest

from awid.did import did_key_from_signing_key
from awid.registry import RegistryClient
from awid_service.testing import REGISTRY_URL, running_registry


def _address_scans(plan):
    if plan.get("Relation Name") == "public_addresses":
        yield plan
    for child in plan.get("Plans", []):
        yield from _address_scans(child)


@pytest.mark.asyncio
async def test_did_address_queries_use_a_did_index_in_both_plans(
    test_db_factory, monkeypatch
):
    domain = "scale.example"
    database = await test_db_factory.create_db(suffix="did_address_plan")
    async with running_registry(database.config.get_dsn()) as registry:
        controller = await registry.ensure_namespace(domain=domain)
        sdk = RegistryClient(registry_url=REGISTRY_URL, transport=registry.transport)

        async def register_identity():
            seed = bytes(SigningKey.generate())
            did_key = did_key_from_signing_key(seed)
            return (await sdk.register_did(did_key, seed)).did_aw, did_key

        try:
            did_aw, did_key = await register_identity()
            for name in ("alpha", "retired", "zeta"):
                await sdk.register_address(domain, name, did_aw, controller, did_key)
            await sdk.delete_address(domain, "retired", controller)
            for number in range(192):
                neighbor, neighbor_key = await register_identity()
                await sdk.register_address(
                    domain, f"neighbor-{number}", neighbor, controller, neighbor_key
                )
            orphan, _ = await register_identity()
        finally:
            await sdk.aclose()

        db = registry.db
        await db.execute("ANALYZE {{tables.public_addresses}}")
        await db.execute("ANALYZE {{tables.did_aw_mappings}}")
        assert await db.fetch_value(
            """
            SELECT EXISTS (
                SELECT 1
                FROM pg_constraint c
                JOIN pg_attribute child ON child.attrelid = c.conrelid
                JOIN pg_attribute parent ON parent.attrelid = c.confrelid
                WHERE c.conname = 'public_addresses_did_aw_fkey'
                  AND c.contype = 'f' AND c.convalidated AND c.confdeltype = 'a'
                  AND c.conrelid = 'awid.public_addresses'::regclass
                  AND c.confrelid = 'awid.did_aw_mappings'::regclass
                  AND child.attname = 'did_aw' AND c.conkey = ARRAY[child.attnum]
                  AND parent.attname = 'did_aw' AND c.confkey = ARRAY[parent.attnum]
            )
            """
        )

        calls = []
        fetch_all = db.fetch_all

        async def record(query, *args):
            if "FROM {{tables.public_addresses}} pa" in query:
                calls.append((query, args))
            return await fetch_all(query, *args)

        path = f"/v1/did/{did_aw}/addresses"
        async with httpx.AsyncClient(
            transport=registry.transport, base_url=REGISTRY_URL
        ) as client:
            with monkeypatch.context() as observe:
                observe.setattr(db, "fetch_all", record)
                response = await client.get(path, params={"limit": 1})
                assert response.status_code == 200, response.text
                first = response.json()
                assert [address["name"] for address in first["addresses"]] == ["alpha"]
                assert first["has_more"] and first["next_cursor"]
                response = await client.get(
                    path, params={"limit": 1, "cursor": first["next_cursor"]}
                )
                assert response.status_code == 200, response.text
                second = response.json()
                assert [address["name"] for address in second["addresses"]] == ["zeta"]
                assert not second["has_more"]

        assert len(calls) == 2
        # The parent-delete FK trigger locks any referencing address, including
        # retired rows. Its nested scan is the statement explained here.
        fk_probe = """
            SELECT 1 FROM ONLY {{tables.public_addresses}} pa
            WHERE $1 = pa.did_aw FOR KEY SHARE OF pa
        """
        calls.append((fk_probe, (orphan,)))
        plans = {}
        async with db.transaction() as tx:
            # Use the same SSD page costs for both plan modes.
            await tx.execute("SET LOCAL random_page_cost = 1")
            for name, (query, args) in zip(
                ("first_page", "cursor_page", "foreign_key"), calls, strict=True
            ):
                await tx.execute("SET LOCAL plan_cache_mode = force_custom_plan")
                custom = await tx.fetch_one(  # nonliteral-call: EXPLAIN the observed address pages or the FK SELECT
                    "EXPLAIN (FORMAT JSON) " + query, *args
                )
                await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
                explain_prepared = await tx.fetch_value(
                    """
                    SELECT format('EXPLAIN (FORMAT JSON) EXECUTE address_plan(%s)',
                                  string_agg(quote_literal(arg), ', ' ORDER BY ord))
                    FROM unnest($1::text[]) WITH ORDINALITY AS args(arg, ord)
                    """,
                    [str(arg) for arg in args],
                )
                await tx.execute(  # nonliteral-call: PREPARE an observed address page or the FK SELECT
                    "PREPARE address_plan AS " + query
                )
                try:
                    generic = await tx.fetch_one(  # nonliteral-call: EXPLAIN EXECUTE of address_plan
                        explain_prepared
                    )
                finally:
                    await tx.execute("DEALLOCATE address_plan")
                plans[f"{name}_custom"] = json.loads(custom["QUERY PLAN"])[0]["Plan"]
                plans[f"{name}_generic"] = json.loads(generic["QUERY PLAN"])[0]["Plan"]

        print(json.dumps(plans))
        problems = []
        for name, plan in plans.items():
            scans = list(_address_scans(plan))
            condition = "did_aw = $1" if name.endswith("_generic") else "did_aw ="
            if any(scan["Node Type"] == "Seq Scan" for scan in scans) or not any(
                condition in scan.get("Index Cond", "") for scan in scans
            ):
                problems.append(name)
        assert not problems, f"Missing selective DID index condition in {problems}"
