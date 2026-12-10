"""A machine's signed request admits the agent it runs, on the real AWID.

The holder signs one local certificate for an agent directly under the machine
that asks, while the person above the machine is a current member of exactly
that team. Every refusal leaves no signature and no kept admission.
"""

import base64
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from awid.controller_signing import (
    parse_controller_object,
    parse_controller_request,
    sign_controller_object,
)
from awid.id_certificates import (
    encode_id_chain_header,
    sign_id_certificate,
)
from awid.organisation_record import organisation_record_signing_bytes
from awid.team_certificate import decode_team_certificate
from test_issuance_invitations import (
    client,
    current_person,
    holder_with,
    keypair,
)
from test_native_holder import (
    call,
    commit_identity,
    register_identity,
    register_namespace,
    signature,
)
from test_native_review import revoke

DOMAIN = "holder.example.test"
REGISTRY = "http://registry.test"


async def issue(parent, *, id, key, kind="agent"):
    """``parent``'s signed certificate for ``id``, with the chain above it."""
    signed = await sign_id_certificate(
        {
            "v": 1,
            "type": "aweb.id-certificate",
            "id": id,
            "domain": DOMAIN,
            "parent": {"kind": "identity", "id": parent["identity"]},
            "kind": kind,
            "issuer_key": parent["key"],
            "issued_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        signer=lambda payload: (parent["key"], signature(parent["seed"], payload)),
    )
    return [*parent["chain"], signed]


async def add_machine(registry, person):
    seed, key, identity = await register_identity(registry)
    chain = await issue(person, id=identity, key=key)
    await commit_identity(registry, {"id_chain": chain}, seed, key)
    return {"seed": seed, "key": key, "identity": identity, "chain": chain}


async def add_agent(machine):
    _, key = keypair()
    return {"key": key, "chain": await issue(machine, id=key, key=key)}


async def add_team(holder, registry, name):
    team = holder.store.create_team_key(name)
    root = holder.store.descriptor()
    await registry.controller_request(
        parse_controller_request(
            {
                "operation": "team_register",
                "domain": DOMAIN,
                "name": name,
                "display_name": name,
                "team_did_key": team.did_key,
                "visibility": "private",
            }
        ),
        controllers={"controller": root},
        signer=lambda context: holder.store.sign_controller(context, actor="operator"),
    )
    return team


async def add_member(holder, registry, name, person, *, alias):
    """``person``'s registered global certificate of team ``name``, as a header."""
    team = holder.store.descriptor(team=name)
    sign = lambda context: holder.store.sign_controller(context, actor="operator")  # noqa: E731
    issued = await sign_controller_object(
        parse_controller_object(
            {
                "operation": "team_certificate_issue",
                "domain": DOMAIN,
                "name": name,
                "certificate": {
                    "version": 1,
                    "certificate_id": f"member-{alias}-{name}",
                    "team_id": f"{name}:{DOMAIN}",
                    "team_did_key": team.did_key,
                    "member_did_key": person["key"],
                    "member_did_aw": person["identity"],
                    "alias": alias,
                    "identity_scope": "global",
                    "issued_at": "2026-01-01T00:00:00Z",
                },
            }
        ),
        controller=team,
        signer=sign,
    )
    header = issued["encoded_certificate"]
    await registry.controller_request(
        parse_controller_request(
            {
                "operation": "certificate_register",
                "domain": DOMAIN,
                "name": name,
                "certificate": header,
            }
        ),
        controllers={"controller": team},
        signer=sign,
    )
    return header


async def revoke_membership(holder, registry, name, header):
    team = holder.store.descriptor(team=name)
    await registry.controller_request(
        parse_controller_request(
            {
                "operation": "certificate_revoke",
                "domain": DOMAIN,
                "name": name,
                "certificate_id": decode_team_certificate(header)["certificate_id"],
            }
        ),
        controllers={"controller": team},
        signer=lambda context: holder.store.sign_controller(context, actor="operator"),
    )


async def publish_record(holder, registry, teams):
    """The organisation's signed record: ``admin`` and ``teams``' operations."""
    root = holder.store.descriptor()
    record = {
        "v": 1,
        "domain": DOMAIN,
        "issuer": REGISTRY,
        "definition_commit": None,
        "every_agent_answers_to_a_person": True,
        "admin_team_id": f"admin:{DOMAIN}",
        "teams": [
            {
                "team_id": f"{name}:{DOMAIN}",
                "machine_ids": [],
                "permanent_agents": [],
                "operations": operations,
            }
            for name, operations in {"admin": [], **teams}.items()
        ],
    }
    with holder.store._connection() as db, db:
        signed = holder.store._sign(
            db,
            root,
            organisation_record_signing_bytes(record, domain=DOMAIN),
            operation="organisation_record_sign",
            actor="operator",
        )
    await registry.controller_request(
        parse_controller_request(
            {
                "operation": "namespace_update",
                "domain": DOMAIN,
                "organisation_record": {
                    "record": record,
                    "signature": base64.urlsafe_b64encode(signed).rstrip(b"=").decode(),
                },
            }
        ),
        controllers={"controller": root},
        signer=lambda context: holder.store.sign_controller(context, actor="operator"),
    )


@pytest_asyncio.fixture
async def world(native_holder):
    holder = holder_with(native_holder, {}, policy=None)
    registry = native_holder.registry
    await register_namespace(holder, registry)
    alice = await current_person(holder, registry)
    machine = await add_machine(registry, alice)
    for name in ("crew", "other", "admin", "ops"):
        await add_team(holder, registry, name)
    await publish_record(
        holder,
        registry,
        {"crew": [], "other": [], "ops": ["organisation.human.add"]},
    )
    members = {
        name: await add_member(holder, registry, name, alice, alias="alice")
        for name in ("crew", "other", "admin", "ops")
    }
    return {
        "holder": holder,
        "registry": registry,
        "alice": alice,
        "machine": machine,
        "agent": await add_agent(machine),
        "members": members,
        "native": native_holder,
    }


def request_of(world, *, agent=None, team="crew", membership=None, name="helper"):
    agent = agent or world["agent"]
    return {
        "did_key": agent["key"],
        "name": name,
        "id_chain": encode_id_chain_header(
            {"v": 1, "type": "aweb.id-chain", "certificates": agent["chain"]}
        ),
        "membership": membership or world["members"][team],
    }


async def ask(world, body=None, *, team="crew", machine=None, holder=None):
    machine = machine or world["machine"]
    async with client(holder or world["holder"]) as c:
        return await call(
            c,
            f"/v1/teams/{team}/admissions",
            body if body is not None else request_of(world, team=team),
            **{**machine, "chain": []},
        )


def kept(holder):
    """How much the holder has signed, and the admissions it keeps."""
    with holder.store._connection() as db:
        return (
            db.execute("SELECT count(*) FROM signatures").fetchone()[0],
            db.execute("SELECT count(*) FROM team_admissions").fetchone()[0],
        )


@pytest.mark.asyncio
async def test_a_machine_admits_its_agent_to_its_persons_team_once(world):
    holder, registry = world["holder"], world["registry"]
    signed, _ = kept(holder)

    first = await ask(world)
    assert first.status_code == 200, first.text
    answer = first.json()
    assert answer["state"] == "signed" and answer["team_id"] == f"crew:{DOMAIN}"
    certificate = decode_team_certificate(answer["certificate"])
    assert certificate["member_did_key"] == world["agent"]["key"]
    assert certificate["alias"] == "helper"
    assert certificate["identity_scope"] == "local"
    assert certificate["team_did_key"] == holder.store.descriptor(team="crew").did_key
    assert not {"member_did_aw", "member_address"} & certificate.keys()
    status = await registry.get_team_certificate_status_fresh(
        DOMAIN, "crew", certificate["certificate_id"]
    )
    assert status["status"] == "active"
    # The certificate and the request that registered it, each in the audit.
    assert kept(holder) == (signed + 2, 1)

    again = await ask(world)
    assert again.status_code == 200, again.text
    assert again.json() == {**answer, "state": "kept"}
    assert kept(holder) == (signed + 2, 1)


@pytest.mark.asyncio
async def test_an_admission_the_registry_refuses_is_never_signed_again(world):
    # The registry refuses a second member under alice's name.
    body = request_of(world, name="alice")
    first = await ask(world, body)
    assert first.status_code == 200, first.text
    certificate = first.json()["certificate"]
    identifier = decode_team_certificate(certificate)["certificate_id"]
    assert (
        await world["registry"].get_team_certificate_status_fresh(
            DOMAIN, "crew", identifier
        )
        is None
    )
    signed = kept(world["holder"])

    again = await ask(world, body)
    assert again.json() == {**first.json(), "state": "kept"}
    assert kept(world["holder"]) == signed


async def refused(world, code, message, *args, status=403, **kwargs):
    before = kept(world["holder"])
    answer = await ask(world, *args, **kwargs)
    assert (answer.status_code, answer.json()["error"]["code"]) == (status, code), (
        answer.text
    )
    assert message in answer.json()["error"]["message"]
    assert kept(world["holder"]) == before


@pytest.mark.asyncio
async def test_a_person_who_is_not_a_member_admits_nobody(world):
    bob = await current_person(world["holder"], world["registry"])
    machine = await add_machine(world["registry"], bob)
    await refused(
        world,
        "not_a_team_member",
        "Ask someone who can invite people to this team",
        request_of(world, agent=await add_agent(machine)),
        machine=machine,
    )


@pytest.mark.asyncio
async def test_a_member_of_another_team_admits_nobody(world):
    await refused(
        world,
        "not_a_team_member",
        "Ask someone who can invite people to this team",
        request_of(world, membership=world["members"]["other"]),
    )


@pytest.mark.asyncio
async def test_a_removed_member_admits_nobody(world):
    await revoke_membership(
        world["holder"], world["registry"], "crew", world["members"]["crew"]
    )
    await refused(
        world, "not_a_team_member", "Ask someone who can invite people to this team"
    )


@pytest.mark.asyncio
async def test_a_machine_does_not_admit_another_machines_agent(world):
    other = await add_machine(world["registry"], world["alice"])
    await refused(
        world,
        "agent_not_this_machines",
        "Start the agent on the machine that runs it",
        request_of(world, agent=await add_agent(other)),
    )


@pytest.mark.asyncio
async def test_a_machine_does_not_admit_itself_or_another_machine(world):
    machine = world["machine"]
    nested = await add_machine(world["registry"], machine)
    for agent in (
        {"key": machine["key"], "chain": machine["chain"]},
        {"key": nested["key"], "chain": nested["chain"]},
        {
            "key": machine["key"],
            "chain": await issue(machine, id=machine["key"], key=machine["key"]),
        },
    ):
        await refused(
            world,
            "agent_not_this_machines",
            "Start the agent on the machine that runs it",
            request_of(world, agent=agent),
        )


@pytest.mark.asyncio
async def test_a_machine_under_another_machine_admits_nobody(world):
    nested = await add_machine(world["registry"], world["machine"])
    await refused(
        world,
        "agent_not_this_machines",
        "Start the agent on the machine that runs it",
        request_of(world, agent=await add_agent(nested)),
        machine=nested,
    )


@pytest.mark.asyncio
async def test_a_revoked_machine_admits_nobody(world):
    machine = world["machine"]
    await revoke(world["registry"], world["holder"], machine)
    await refused(world, "agent_identity_invalid", "machine add", status=403)


@pytest.mark.asyncio
async def test_a_person_whose_id_is_revoked_admits_nobody(world):
    await revoke(world["registry"], world["holder"], world["alice"])
    await refused(world, "agent_identity_invalid", "machine add", status=403)


@pytest.mark.asyncio
@pytest.mark.parametrize("team", ["admin", "ops"])
async def test_a_machine_never_asks_for_a_team_with_the_organisations_powers(
    world, team
):
    await refused(world, "person_must_admit", "A person must add this agent", team=team)


@pytest.mark.asyncio
async def test_a_team_the_organisation_has_not_published_admits_nobody(world):
    await publish_record(world["holder"], world["registry"], {"other": []})
    await refused(world, "team_not_published", "Apply the organisation's definition")


@pytest.mark.asyncio
async def test_a_team_whose_key_is_not_held_admits_nobody(world):
    await refused(
        world,
        "team_key_not_held",
        "This key holder does not hold the team's key",
        request_of(world),
        team="elsewhere",
    )


@pytest.mark.asyncio
async def test_a_kept_admission_is_not_answered_under_another_name(world):
    assert (await ask(world)).status_code == 200
    await refused(
        world,
        "admission_conflict",
        "already admitted under another name",
        request_of(world, name="other-name"),
        status=409,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change", [{"name": "Not A Name"}, {"extra": "x"}, {"did_key": 1}]
)
async def test_a_malformed_request_admits_nobody(world, change):
    before = kept(world["holder"])
    answer = await ask(world, {**request_of(world), **change})
    assert answer.status_code == 400
    assert answer.json()["error"]["code"] == "request_invalid"
    assert kept(world["holder"]) == before


@pytest.mark.asyncio
async def test_an_unavailable_registry_admits_nobody(world):
    from awid.registry import RegistryClient

    holder = world["holder"]
    holder.registry = RegistryClient("http://127.0.0.1:1")
    await refused(
        world, "status_unavailable", "could not read the registry", status=503
    )
    await holder.registry.aclose()


def test_a_version_7_store_migrates_with_keys_and_audit_unchanged(tmp_path):
    import sqlite3

    from aweb_key_holder.keys import KeyStore, Refused
    from legacy_schema import remove_team_admissions

    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    descriptor, audit = store.descriptor(), store.audit()
    with sqlite3.connect(store.directory / "holder.sqlite") as db:
        remove_team_admissions(db)
        db.execute("PRAGMA user_version=7")
    with pytest.raises(Refused, match="schema_unavailable"):
        KeyStore.open(store.directory)
    store.migrate()
    reopened = KeyStore.open(store.directory)
    assert reopened.descriptor() == descriptor and reopened.audit() == audit
    assert kept(type("Opened", (), {"store": reopened})) == (0, 0)
