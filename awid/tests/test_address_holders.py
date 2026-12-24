"""The namespace controller's holders read, and the custody an address records.

Persons share their namespace's names with agents, so a controller must see a
person's name before asking for it; the anonymous list and occupancy leave
persons out. An address states who holds its identity's key, and every read
serves it (docs/awid-sot.md, "Addresses"). Real routes and PostgreSQL; the
person is a human ID registered through the ID tree.
"""

from __future__ import annotations

import json

import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid.controller_signing import ControllerDescriptor, parse_controller_request
from awid.did import did_key_from_signing_key
from awid.registry import RegistryClient, RegistryError
from awid_service.testing import REGISTRY_URL, running_registry
from conftest import build_signed_headers
from address_name_rule_migration import spell_as_before_the_name_rule
from id_tree_support import DOMAIN, Tree, covering_headers, did_aw, did_key, seed

ADDRESSES = f"/v1/namespaces/{DOMAIN}/addresses"


async def _register(tree, name: str, owner: str, *, custody: str | None = None):
    fields = {"name": name, "did_aw": did_aw(owner), "current_did_key": did_key(owner)}
    if custody is not None:
        fields["identity_custody"] = custody
    body = json.dumps(fields).encode()
    return await tree.client.post(
        ADDRESSES,
        content=body,
        headers=covering_headers(
            "root",
            method="POST",
            path=ADDRESSES,
            body=body,
            domain=DOMAIN,
            operation="register_address",
            name=name,
        ),
    )


async def _holders(tree, name: str, *, signer: str = "root"):
    path = f"{ADDRESSES}/{name}/holders"
    return await tree.client.get(
        path,
        headers=covering_headers(
            signer,
            method="GET",
            path=path,
            body=b"",
            domain=DOMAIN,
            operation="read_addresses",
            name=name,
        ),
    )


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    """alice is a registered human ID; global-agent is an agent under her."""
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    for key_name in ("alice", "global_agent"):
        await tree.did(key_name)
    await tree.enroll("alice", "global-agent")
    return tree


@pytest.mark.asyncio
async def test_controller_finds_a_person_the_public_reads_leave_out(tree):
    assert (await _register(tree, "alice", "alice")).status_code == 200
    assert (await _register(tree, "helper", "global_agent")).status_code == 200

    # The controller asks by any spelling and sees who holds the folded name.
    person = await _holders(tree, "ALICE")
    assert person.status_code == 200, person.text
    assert [(a["name"], a["did_aw"]) for a in person.json()["addresses"]] == [
        ("alice", did_aw("alice"))
    ]
    agent = await _holders(tree, "HELPER")
    assert [a["name"] for a in agent.json()["addresses"]] == ["helper"]
    free = await _holders(tree, "bob")
    assert free.status_code == 200 and free.json() == {"addresses": []}

    # Anonymous enumeration and occupancy still leave the person out.
    listed = await tree.client.get(ADDRESSES)
    assert [a["name"] for a in listed.json()["addresses"]] == ["helper"]
    occupancy = await tree.client.post(
        f"{ADDRESSES}/occupancy", json={"keys": ["alice", "helper"]}
    )
    assert occupancy.status_code == 200, occupancy.text
    assert occupancy.json() == {"occupied": [False, True]}

    # The exact name she gave someone still resolves.
    resolved = await tree.client.get(f"{ADDRESSES}/alice")
    assert resolved.status_code == 200, resolved.text


@pytest.mark.asyncio
async def test_holders_read_is_the_controllers_alone(tree):
    assert (await _register(tree, "alice", "alice")).status_code == 200
    path = f"{ADDRESSES}/alice/holders"

    assert (await _holders(tree, "alice", signer="alice")).status_code == 403
    assert (await tree.client.get(path)).status_code == 401
    # The controller's own signature without the covering envelope is refused.
    legacy = build_signed_headers(
        seed("root"),
        did_key("root"),
        domain=DOMAIN,
        operation="read_addresses",
        name="alice",
    )
    assert (await tree.client.get(path, headers=legacy)).status_code == 401


@pytest.mark.asyncio
async def test_a_persons_address_carries_its_identity_custody(tree):
    held = await _register(tree, "alice", "alice", custody="hosted_custodial")
    assert held.status_code == 200, held.text
    assert held.json()["identity_custody"] == "hosted_custodial"
    assert (await _register(tree, "helper", "global_agent")).status_code == 200

    async def served(name: str) -> list[str]:
        resolved = await tree.client.get(f"{ADDRESSES}/{name}")
        holders = await _holders(tree, name)
        owner = "alice" if name == "alice" else "global_agent"
        own = await tree.client.get(f"/v1/did/{did_aw(owner)}/addresses")
        assert own.status_code == 200, own.text
        return [
            resolved.json()["identity_custody"],
            holders.json()["addresses"][0]["identity_custody"],
            own.json()["addresses"][0]["identity_custody"],
        ]

    assert await served("alice") == ["hosted_custodial"] * 3
    # An address registered without a statement is self-held.
    assert await served("helper") == ["self"] * 3

    # The same address again is idempotent only with the same statement.
    again = await _register(tree, "alice", "alice", custody="hosted_custodial")
    assert again.status_code == 200, again.text
    assert again.json()["address_id"] == held.json()["address_id"]
    assert (await _register(tree, "alice", "alice")).status_code == 409
    assert await served("alice") == ["hosted_custodial"] * 3


async def _reassign(tree, name: str, owner: str, *, custody: str | None = None):
    fields = {"did_aw": did_aw(owner), "current_did_key": did_key(owner)}
    if custody is not None:
        fields["identity_custody"] = custody
    body = json.dumps(fields).encode()
    path = f"{ADDRESSES}/{name}/reassign"
    return await tree.client.post(
        path,
        content=body,
        headers=covering_headers(
            "root",
            method="POST",
            path=path,
            body=body,
            domain=DOMAIN,
            operation="reassign_address",
            name=name,
        ),
    )


@pytest.mark.asyncio
async def test_reassigning_an_address_states_the_new_holders_custody(tree):
    held = await _register(tree, "alice", "alice", custody="hosted_custodial")
    assert held.status_code == 200, held.text

    # Absent means self: the address does not keep the old identity's custody.
    moved = await _reassign(tree, "alice", "global_agent")
    assert moved.status_code == 200, moved.text
    assert moved.json()["identity_custody"] == "self"
    resolved = await tree.client.get(f"{ADDRESSES}/alice")
    assert resolved.json()["identity_custody"] == "self"

    back = await _reassign(tree, "alice", "alice", custody="hosted_custodial")
    assert back.status_code == 200, back.text
    resolved = await tree.client.get(f"{ADDRESSES}/alice")
    assert resolved.json()["did_aw"] == did_aw("alice")
    assert resolved.json()["identity_custody"] == "hosted_custodial"

    # The legacy signature does not cover the body, so it cannot state custody.
    legacy = await tree.client.post(
        f"{ADDRESSES}/alice/reassign",
        json={
            "did_aw": did_aw("global_agent"),
            "current_did_key": did_key("global_agent"),
            "identity_custody": "hosted_custodial",
        },
        headers=build_signed_headers(
            seed("root"),
            did_key("root"),
            domain=DOMAIN,
            operation="reassign_address",
            name="alice",
        ),
    )
    assert legacy.status_code == 401, legacy.text
    resolved = await tree.client.get(f"{ADDRESSES}/alice")
    assert resolved.json()["did_aw"] == did_aw("alice")


@pytest.mark.asyncio
async def test_custody_needs_a_signature_that_covers_the_body(tree):
    response = await tree.client.post(
        ADDRESSES,
        json={
            "name": "alice",
            "did_aw": did_aw("alice"),
            "current_did_key": did_key("alice"),
            "identity_custody": "hosted_custodial",
        },
        headers=build_signed_headers(
            seed("root"),
            did_key("root"),
            domain=DOMAIN,
            operation="register_address",
            name="alice",
        ),
    )
    assert response.status_code == 401, response.text
    assert (await tree.client.get(f"{ADDRESSES}/alice")).status_code == 404


@pytest_asyncio.fixture
async def registry(test_db_factory):
    database = await test_db_factory.create_db(suffix="address_holders")
    async with running_registry(database.config.get_dsn()) as running:
        domain = "holders.example"
        running.domain = domain
        running.controller = await running.ensure_namespace(domain=domain)
        running.sdk = RegistryClient(
            registry_url=REGISTRY_URL, transport=running.transport
        )
        try:
            yield running
        finally:
            await running.sdk.aclose()


@pytest.mark.asyncio
async def test_registry_client_reads_holders_and_states_custody(registry):
    sdk, domain = registry.sdk, registry.domain
    seed_bytes = bytes(SigningKey.generate())
    key = did_key_from_signing_key(seed_bytes)
    identity = (await sdk.register_did(key, seed_bytes)).did_aw

    registered = await sdk.register_address(
        domain,
        "maria",
        identity,
        registry.controller,
        key,
        identity_custody="hosted_custodial",
    )
    assert registered.identity_custody == "hosted_custodial"

    [holder] = await sdk.address_holders(domain, "maria", registry.controller)
    assert (holder.name, holder.did_aw, holder.identity_custody) == (
        "maria",
        identity,
        "hosted_custodial",
    )
    assert (await sdk.resolve_address(domain, "maria")).identity_custody == (
        "hosted_custodial"
    )
    assert await sdk.address_holders(domain, "nobody", registry.controller) == []

    with pytest.raises(RegistryError) as refused:
        await sdk.address_holders(domain, "maria", bytes(SigningKey.generate()))
    assert refused.value.status_code == 403


@pytest.mark.asyncio
async def test_a_key_holder_reads_holders_through_the_typed_operation(registry):
    sdk, domain = registry.sdk, registry.domain
    seed_bytes = bytes(SigningKey.generate())
    key = did_key_from_signing_key(seed_bytes)
    identity = (await sdk.register_did(key, seed_bytes)).did_aw
    controller_key = did_key_from_signing_key(registry.controller)
    controllers = {
        "controller": ControllerDescriptor("namespace", domain, controller_key, "k", 0)
    }

    def signer(context):
        signed = SigningKey(registry.controller).sign(context.signing_bytes())
        return controller_key, signed.signature

    registered = await sdk.controller_request(
        parse_controller_request(
            {
                "operation": "address_register",
                "domain": domain,
                "name": "maria",
                "did_aw": identity,
                "current_did_key": key,
                "identity_custody": "hosted_custodial",
            }
        ),
        controllers=controllers,
        signer=signer,
    )
    assert registered["identity_custody"] == "hosted_custodial"

    answer = await sdk.controller_request(
        parse_controller_request(
            {"operation": "address_holders_read", "domain": domain, "name": "MARIA"}
        ),
        controllers=controllers,
        signer=signer,
    )
    assert [
        (a["name"], a["did_aw"], a["identity_custody"]) for a in answer["addresses"]
    ] == [("maria", identity, "hosted_custodial")]


@pytest.mark.parametrize(
    "name",
    [
        "Bob",
        "a.b",
        "a/b",
        "a~b",
        "_bob",
        " bob",
        "bob\n",
        "bo\x00b",
        "bo\u200bb",
        "b\u043eb",
        "b" * 65,
    ],
    ids=[
        "upper-case",
        "dot",
        "slash",
        "tilde",
        "leading-underscore",
        "leading-space",
        "newline",
        "nul",
        "zero-width",
        "cyrillic-o",
        "65-characters",
    ],
)
@pytest.mark.asyncio
async def test_a_new_name_outside_the_rule_is_refused_before_the_database(tree, name):
    refused = await _register(tree, name, "alice")

    assert refused.status_code == 422, refused.text
    assert refused.json()["detail"][0]["loc"] == ["body", "name"]
    own = await tree.client.get(f"/v1/did/{did_aw('alice')}/addresses")
    assert own.json()["addresses"] == []


@pytest.mark.parametrize("name", ["b", "0-bob_1", "b" * 64])
@pytest.mark.asyncio
async def test_a_name_inside_the_rule_is_registered(tree, name):
    registered = await _register(tree, name, "alice")

    assert registered.status_code == 200, registered.text
    assert registered.json()["name"] == name


@pytest.mark.asyncio
async def test_an_address_older_than_the_rule_is_read_moved_and_deleted_by_its_name(
    tree, awid_db_infra
):
    assert (await _register(tree, "bob", "alice")).status_code == 200
    db = awid_db_infra.get_manager("aweb")
    await spell_as_before_the_name_rule(db, "bob", "Bob_Older")

    moved = await _reassign(tree, "Bob_Older", "global_agent")
    assert moved.status_code == 200, moved.text
    path = f"{ADDRESSES}/Bob_Older"
    resolved = await tree.client.get(path)
    assert resolved.json()["did_aw"] == did_aw("global_agent")

    deleted = await tree.client.delete(
        path,
        headers=covering_headers(
            "root",
            method="DELETE",
            path=path,
            body=b"",
            domain=DOMAIN,
            operation="delete_address",
            name="Bob_Older",
        ),
    )
    assert deleted.status_code == 200, deleted.text
    assert (await tree.client.get(path)).status_code == 404
