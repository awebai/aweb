"""Address occupancy: which normalized names a namespace holds, over real HTTP.

A name occupies a key when its name.strip().lower() equals the key and the
address list would include it. Exact resolution stays by exact name. Names that
are not their own key were registered before the name rule.
"""

import json
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid.did import did_key_from_signing_key
from awid.registry import RegistryClient
from awid_service.testing import REGISTRY_URL, running_registry
from address_name_rule_migration import spell_as_before_the_name_rule

DOMAIN = "occupancy.example"
OCCUPANCY = f"/v1/namespaces/{DOMAIN}/addresses/occupancy"


@pytest_asyncio.fixture
async def registry(test_db_factory):
    database = await test_db_factory.create_db(suffix="address_occupancy")
    async with running_registry(database.config.get_dsn()) as running:
        controller = await running.ensure_namespace(domain=DOMAIN)
        sdk = RegistryClient(registry_url=REGISTRY_URL, transport=running.transport)
        running.sdk = sdk
        running.controller = controller
        try:
            yield running
        finally:
            await sdk.aclose()


async def _register(registry, name, *, domain=DOMAIN, controller=None):
    seed = bytes(SigningKey.generate())
    did_key = did_key_from_signing_key(seed)
    did_aw = (await registry.sdk.register_did(did_key, seed)).did_aw
    await registry.sdk.register_address(
        domain, name, did_aw, controller or registry.controller, did_key
    )


async def _register_older(registry, older):
    name = f"n{uuid4().hex}"
    await _register(registry, name)
    await spell_as_before_the_name_rule(registry.db, name, older)


async def _occupancy(registry, keys, *, path=OCCUPANCY):
    async with httpx.AsyncClient(
        transport=registry.transport, base_url=REGISTRY_URL
    ) as client:
        return await client.post(path, json={"keys": keys})


@pytest.mark.asyncio
async def test_occupancy_holds_a_key_for_each_normalized_registered_name(registry):
    # Mixed case, surrounding whitespace (U+001C is Python whitespace too) and
    # the Kelvin sign, which Python lowers to "k".
    for name in ("Maria-Alice", "  maria-bob\t", "\x1cmaria-carol", "Kate"):
        await _register_older(registry, name)

    response = await _occupancy(
        registry,
        [
            "maria-alice",
            "maria-bob",
            "maria-carol",
            "kate",
            "maria-dave",
            "Maria-Alice",
        ],
    )

    assert response.status_code == 200, response.text
    # Keys compare bytewise: the caller normalizes, and "Maria-Alice" is no key.
    assert response.json() == {"occupied": [True, True, True, True, False, False]}


@pytest.mark.asyncio
async def test_occupancy_follows_every_record_on_one_key_through_deletion(registry):
    await _register_older(registry, "Maria-Eve")
    await _register(registry, "maria-eve")
    await _register(registry, "maria-frank")

    first = await _occupancy(registry, ["maria-eve", "maria-frank", "maria-grace"])
    await registry.sdk.delete_address(DOMAIN, "maria-eve", registry.controller)
    one_left = await _occupancy(registry, ["maria-eve"])
    await registry.sdk.delete_address(DOMAIN, "Maria-Eve", registry.controller)
    await registry.sdk.delete_address(DOMAIN, "maria-frank", registry.controller)
    none_left = await _occupancy(registry, ["maria-eve", "maria-frank"])

    assert first.json() == {"occupied": [True, True, False]}
    assert one_left.json() == {"occupied": [True]}
    assert none_left.json() == {"occupied": [False, False]}


@pytest.mark.asyncio
async def test_occupancy_is_scoped_to_the_namespace(registry):
    other = await registry.ensure_namespace(domain="other.example")
    await _register(registry, "maria-alice", domain="other.example", controller=other)

    response = await _occupancy(registry, ["maria-alice"])

    assert response.json() == {"occupied": [False]}


@pytest.mark.asyncio
async def test_exact_resolution_is_unchanged_by_normalized_occupancy(registry):
    await _register_older(registry, "Maria-Alice")

    exact = await registry.sdk.resolve_address(DOMAIN, "Maria-Alice")
    folded = await registry.sdk.resolve_address(DOMAIN, "maria-alice")

    assert exact is not None and exact.name == "Maria-Alice"
    assert folded is None


@pytest.mark.asyncio
async def test_occupancy_of_an_unknown_namespace_is_not_found(registry):
    response = await _occupancy(
        registry,
        ["maria-alice"],
        path="/v1/namespaces/absent.example/addresses/occupancy",
    )

    assert response.status_code == 404, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "keys",
    [
        [],
        ["k"] * 101,
        [""],
        ["k" * 513],
        [1],
        ["maria\x00alice"],
    ],
    ids=[
        "empty",
        "over-100",
        "empty-key",
        "over-512",
        "not-text",
        "nul",
    ],
)
async def test_occupancy_refuses_a_malformed_batch(registry, keys):
    response = await _occupancy(registry, keys)

    assert response.status_code == 422, response.text


@pytest.mark.asyncio
async def test_occupancy_answers_keys_next_to_the_unrepresentable_ones(registry):
    # PostgreSQL text holds every code point but U+0000; its neighbour U+0001,
    # and U+E000 just past the surrogates, are ordinary keys.
    await _register_older(registry, "maria\x01alice")

    response = await _occupancy(registry, ["maria\x01alice", "maria\ue000alice"])

    assert response.status_code == 200, response.text
    assert response.json() == {"occupied": [True, False]}


@pytest.mark.asyncio
async def test_registry_client_reads_occupancy_positionally(registry):
    await _register(registry, "maria-bob")

    occupied = await registry.sdk.address_occupancy(
        DOMAIN, ["maria-alice", "maria-bob", "maria-carol"]
    )

    assert occupied == [False, True, False]


def _address_scans(plan):
    if plan.get("Relation Name") == "public_addresses":
        yield plan
    for child in plan.get("Plans", []):
        yield from _address_scans(child)


@pytest.mark.asyncio
async def test_occupancy_probes_the_name_key_index_in_both_plans(registry, monkeypatch):
    for number in range(150):
        await _register(registry, f"neighbor-{number:03d}")
    await _register_older(registry, "Maria-Alice")
    db = registry.db
    await db.execute("ANALYZE {{tables.public_addresses}}")
    await db.execute("ANALYZE {{tables.did_aw_mappings}}")

    calls = []
    fetch_all = db.fetch_all

    async def record(query, *args):
        if "{{tables.public_addresses}}" in query:
            calls.append((query, args))
        return await fetch_all(query, *args)

    with monkeypatch.context() as observe:
        observe.setattr(db, "fetch_all", record)
        response = await _occupancy(registry, ["maria-alice", "maria-bob"])
    assert response.json() == {"occupied": [True, False]}
    assert len(calls) == 1
    query, args = calls[0]

    plans = {}
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL random_page_cost = 1")
        await tx.execute("SET LOCAL plan_cache_mode = force_custom_plan")
        custom = (
            await tx.fetch_one(  # nonliteral-call: EXPLAIN the observed occupancy read
                "EXPLAIN (FORMAT JSON) " + query, *args
            )
        )
        await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        # EXPLAIN EXECUTE takes no bind parameters: quote the observed ones.
        namespace_id, keys = args
        explain_prepared = await tx.fetch_value(
            "SELECT format('EXPLAIN (FORMAT JSON) EXECUTE occupancy_plan(%L::uuid, %L::text[])',"
            " $1::text, $2::text[]::text)",
            str(namespace_id),
            list(keys),
        )
        await tx.execute(  # nonliteral-call: PREPARE the observed occupancy read
            "PREPARE occupancy_plan AS " + query
        )
        try:
            generic = await tx.fetch_one(  # nonliteral-call: EXPLAIN EXECUTE of occupancy_plan
                explain_prepared
            )
        finally:
            await tx.execute("DEALLOCATE occupancy_plan")
        plans["custom"] = json.loads(custom["QUERY PLAN"])[0]["Plan"]
        plans["generic"] = json.loads(generic["QUERY PLAN"])[0]["Plan"]

    problems = []
    for name, plan in plans.items():
        scans = list(_address_scans(plan))
        if not scans or any(
            scan["Node Type"] == "Seq Scan"
            or "name_key" not in scan.get("Index Cond", "")
            for scan in scans
        ):
            problems.append(name)
    assert not problems, f"No name_key index condition in {problems}: {plans}"
