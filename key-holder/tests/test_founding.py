"""The namespace acts of an organisation whose namespace key the holder
keeps, on real DNS and AWID and the holder's signed HTTP.

docs/human-approval-architecture.md, "The key holder": the operator names
the founder; the founder's client makes the team keys and asks the holder
for each act of the namespace key; after the record, an admin asks.
"""

import json

import httpx
import pytest
from awid.did import stable_id_from_did_key
from awid.id_certificates import verify_id_certificate
from awid.registry import RegistryClient
from organisation_fixture import admit_person, organisation_record
from test_issuance_invitations import client, code, holder_with, keypair
from test_native_holder import call, commit_identity

from aweb_key_holder.cli import revoke_person
from aweb_key_holder.founding import name_founder, publish_organisation
from aweb_key_holder.keys import Refused


def someone():
    seed, key = keypair()
    return {
        "seed": seed,
        "key": key,
        "identity": stable_id_from_did_key(key),
        "chain": [],
    }


async def act(holder, person, body, *, certificate=""):
    async with client(holder) as c:
        if certificate:
            c.headers["X-AWID-Team-Certificate"] = certificate
        return await call(c, "/v1/organisation/acts", body, **person)


def published(holder, registry):
    root = holder.store.descriptor()
    return registry.get_public_organisation_record(
        root.domain,
        controller_did_key=root.did_key,
        registry_origin=registry.registry_url,
    )


def team(name, key):
    return {
        "operation": "team_register",
        "name": name,
        "display_name": name,
        "team_did_key": key,
    }


@pytest.mark.asyncio
async def test_the_named_founder_founds_through_the_holders_acts(native_holder):
    holder = holder_with(native_holder, {}, policy=None)
    registry = native_holder.registry
    root = holder.store.descriptor()
    alice, mallory = someone(), someone()

    # Before the operator names a founder nobody is served.
    untouched = holder.store.audit()
    refused = await act(holder, alice, {"operation": "namespace_register"})
    assert refused.status_code == 403 and code(refused) == "not_the_founder"
    with pytest.raises(Refused, match="identity_key_mismatch"):
        name_founder(holder.store, alice["identity"], mallory["key"])
    named = name_founder(holder.store, alice["identity"], alice["key"])
    assert named["controller"] == root.did_key and named["founder"] == alice["identity"]
    assert name_founder(holder.store, alice["identity"], alice["key"]) == named
    with pytest.raises(Refused, match="organisation_already_founded"):
        name_founder(holder.store, mallory["identity"], mallory["key"])
    for body in (
        {"operation": "namespace_register"},
        {"operation": "founder_certificate"},
        team("admin", mallory["key"]),
    ):
        refused = await act(holder, mallory, body)
        assert refused.status_code == 403 and code(refused) == "not_the_founder"
    assert holder.store.audit() == untouched
    assert await registry.get_namespace_fresh(root.domain) is None

    # What is not on the list is not served, to the founder either.
    for body in (
        {"operation": "namespace_rotate"},
        {"operation": "namespace_delete"},
        {"operation": "address_reassign", "name": "alice"},
        {"operation": "namespace_register", "controller_did": mallory["key"]},
    ):
        refused = await act(holder, alice, body)
        assert refused.status_code in (400, 403), refused.text
        assert code(refused) in ("operation_not_served", "request_invalid")
    assert holder.store.audit() == untouched

    world = await founded_as(native_holder, holder, alice)
    verify_id_certificate(world["issued"]["certificate"], issuer_key=root.did_key)
    assert world["address"] == f"{root.domain}/alice"
    held = await registry.resolve_address_fresh(root.domain, "alice")
    assert (held.did_aw, held.current_did_key) == (alice["identity"], alice["key"])
    assert await published(holder, registry) == world["record"]
    # The founder's certificate is the same bytes however often it is asked.
    with holder.store._connection() as db:
        kept = db.execute("SELECT person, certificate FROM founding").fetchall()
    assert [row[0] for row in kept] == [alice["identity"]] and kept[0][1]


async def founded_as(native_holder, holder, alice):
    registry = native_holder.registry
    assert (
        await act(holder, alice, {"operation": "namespace_register"})
    ).status_code == 200
    assert (
        await act(holder, alice, {"operation": "namespace_register"})
    ).status_code == 200
    # An address needs the ID registered, which only the founder's key does.
    early = await act(holder, alice, {"operation": "founder_address", "name": "alice"})
    assert early.status_code == 409 and code(early) == "id_not_registered"
    issued = await act(holder, alice, {"operation": "founder_certificate"})
    again = await act(holder, alice, {"operation": "founder_certificate"})
    assert issued.status_code == 200 and again.json() == issued.json()
    await registry.register_did(alice["key"], alice["seed"])
    await commit_identity(
        registry,
        {"id_chain": [issued.json()["certificate"]]},
        alice["seed"],
        alice["key"],
    )
    bad = await act(holder, alice, {"operation": "founder_address", "name": "Alice"})
    assert bad.status_code == 400 and code(bad) == "name_invalid"
    address = await act(
        holder, alice, {"operation": "founder_address", "name": "alice"}
    )
    assert address.status_code == 200, address.text
    for name in ("admin", "main"):
        assert (await act(holder, alice, team(name, keypair()[1]))).status_code == 200
    record = organisation_record(holder, {"admin": [], "main": []})
    first = await act(
        holder, alice, {"operation": "organisation_record", "record": record}
    )
    assert first.status_code == 200, first.text
    return {
        "address": address.json()["address"],
        "record": record,
        "issued": issued.json(),
    }


@pytest.mark.asyncio
async def test_after_the_record_an_admin_asks_and_the_founding_is_over(native_holder):
    """The team keys here are in the holder's store only so that the test can
    sign Alice's admin certificate."""
    holder = holder_with(native_holder, {}, policy=None)
    registry = native_holder.registry
    root = holder.store.descriptor()
    alice, mallory = someone(), someone()
    name_founder(holder.store, alice["identity"], alice["key"])
    assert (
        await act(holder, alice, {"operation": "namespace_register"})
    ).status_code == 200
    issued = await act(holder, alice, {"operation": "founder_certificate"})
    await registry.register_did(alice["key"], alice["seed"])
    await commit_identity(
        registry,
        {"id_chain": [issued.json()["certificate"]]},
        alice["seed"],
        alice["key"],
    )
    assert (
        await act(holder, alice, {"operation": "founder_address", "name": "alice"})
    ).status_code == 200
    keys = {
        name: holder.store.create_team_key(name) for name in ("admin", "main", "crew")
    }
    for name in ("admin", "main"):
        assert (
            await act(holder, alice, team(name, keys[name].did_key))
        ).status_code == 200
    certificate = await admit_person(
        holder.store,
        registry,
        "admin",
        person=alice["identity"],
        key=alice["key"],
        alias="alice",
        address=f"{root.domain}/alice",
    )
    record = organisation_record(holder, {"admin": [], "main": []})
    body = {"operation": "organisation_record", "record": record}
    assert (await act(holder, alice, body)).status_code == 200
    alice["chain"] = [issued.json()["certificate"]]

    # The founding is over: its acts are refused, and being the founder is
    # no longer an authority.
    for over in (
        {"operation": "founder_certificate"},
        {"operation": "namespace_register"},
    ):
        refused = await act(holder, alice, over, certificate=certificate)
        assert refused.status_code == 409, refused.text
        assert code(refused) == "organisation_already_founded"
    changed = organisation_record(
        holder, {"admin": [], "main": [], "crew": ["teams.create"]}
    )
    change = {"operation": "organisation_record", "record": changed}
    signed = holder.store.audit()
    # Not a member's certificate, not a current identity of the
    # organisation, and somebody else's certificate.
    for asker, presented, status, refusal in (
        (alice, "", 403, "issuing_team_required"),
        (mallory, certificate, 401, "identity_chain_required"),
        (someone(), "", 401, "identity_chain_required"),
    ):
        refused = await act(holder, asker, change, certificate=presented)
        assert (refused.status_code, code(refused)) == (status, refusal)
    assert (
        holder.store.audit() == signed and await published(holder, registry) == record
    )

    # A name another key holds is the registry's to refuse, and its answer
    # reaches the asker.
    taken = await act(
        holder, alice, team("main", keypair()[1]), certificate=certificate
    )
    assert taken.status_code == 409 and code(taken) == "registry_refused"
    assert taken.json()["error"]["registry"]["status"] == 409
    # An admin registers a team and changes the record.
    assert (
        await act(
            holder, alice, team("crew", keys["crew"].did_key), certificate=certificate
        )
    ).status_code == 200
    assert (
        await act(holder, alice, change, certificate=certificate)
    ).status_code == 200
    assert await published(holder, registry) == changed
    # Creating teams moved to crew: Alice's admin certificate no longer does.
    other = holder.store.create_team_key("other")
    refused = await act(
        holder, alice, team("other", other.did_key), certificate=certificate
    )
    assert refused.status_code == 403 and code(refused) == "issuing_team_required"
    # A record for another domain is not signed.
    foreign = {**changed, "domain": "elsewhere.example.test"}
    refused = await act(
        holder,
        alice,
        {"operation": "organisation_record", "record": foreign},
        certificate=certificate,
    )
    assert refused.status_code == 400, refused.text
    assert await published(holder, registry) == changed


@pytest.mark.asyncio
async def test_a_domain_registered_under_another_key_is_not_founded(
    native_holder, tmp_path
):
    """Naming this holder's key in such a domain's DNS would be a key change,
    which ends every ID issued before."""
    from aweb_key_holder.keys import KeyStore

    holder = holder_with(native_holder, {}, policy=None)
    root = holder.store.descriptor()
    await holder._controller(
        root, "namespace_register", actor="test", controller_did=root.did_key
    )
    theirs = holder_with(native_holder, {}, policy=None)
    theirs.store = KeyStore.create(tmp_path / "stranger", organisation=root.domain)
    alice = someone()
    name_founder(theirs.store, alice["identity"], alice["key"])
    refused = await act(theirs, alice, {"operation": "namespace_register"})
    assert refused.status_code == 409 and code(refused) == "namespace_under_another_key"
    assert theirs.store.audit() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["given", "lost"])
async def test_a_founding_stays_over_when_the_registry_loses_the_record(
    native_holder, answer
):
    """A registry restored from an older copy says that there is no record.
    The founder has no authority again for that, also when the answer to the
    first publication never reached the holder."""
    holder, alice = await with_an_id(native_holder)
    registry = native_holder.registry
    for name in ("admin", "main"):
        assert (await act(holder, alice, team(name, keypair()[1]))).status_code == 200
    record = organisation_record(holder, {"admin": [], "main": []})
    first = {"operation": "organisation_record", "record": record}
    if answer == "given":
        assert (await act(holder, alice, first)).status_code == 200
    else:
        await publish_organisation(holder, record, actor=alice["key"], create_only=True)
        # The next request sees the record, whoever asks.
        seen = await act(holder, someone(), first)
        assert seen.status_code == 401, seen.text

    class Lost(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            response = await registry.transport.handle_async_request(request)
            domain = holder.store.descriptor().domain
            if (
                request.method != "GET"
                or request.url.path != f"/v1/namespaces/{domain}"
            ):
                return response
            namespace = json.loads(await response.aread())
            namespace.pop("organisation_record", None)
            return httpx.Response(200, json=namespace)

    holder.registry = RegistryClient(registry.registry_url, transport=Lost())
    signed = holder.store.audit()
    for body in (
        team("late", keypair()[1]),
        first,
        {"operation": "founder_certificate"},
        {"operation": "delivery_origin", "origin": "https://other.example.test"},
    ):
        refused = await act(holder, alice, body)
        assert code(refused) == "organisation_unpublished", refused.text
    assert holder.store.audit() == signed


async def with_an_id(native_holder):
    """A holder and its named founder, whose ID is issued and registered."""
    holder = holder_with(native_holder, {}, policy=None)
    registry = native_holder.registry
    alice = someone()
    name_founder(holder.store, alice["identity"], alice["key"])
    assert (
        await act(holder, alice, {"operation": "namespace_register"})
    ).status_code == 200
    issued = await act(holder, alice, {"operation": "founder_certificate"})
    await registry.register_did(alice["key"], alice["seed"])
    await commit_identity(
        registry,
        {"id_chain": [issued.json()["certificate"]]},
        alice["seed"],
        alice["key"],
    )
    return holder, alice


@pytest.mark.asyncio
async def test_a_registry_that_fails_is_said_as_that(native_holder):
    """Who may ask is read at the registry: when that read fails nothing is
    known to be done, and the asker is told so."""
    holder = holder_with(native_holder, {}, policy=None)
    alice = someone()
    name_founder(holder.store, alice["identity"], alice["key"])

    def unreachable(request):
        raise httpx.ConnectError("down")

    for answer in (unreachable, lambda request: httpx.Response(503, json={})):
        holder.registry = RegistryClient(
            "http://registry.test", transport=httpx.MockTransport(answer)
        )
        refused = await act(holder, alice, {"operation": "namespace_register"})
        assert (refused.status_code, code(refused)) == (503, "status_unavailable")


@pytest.mark.asyncio
async def test_a_founder_gets_one_address_whatever_they_ask_later(native_holder):
    holder, alice = await with_an_id(native_holder)
    registry = native_holder.registry
    domain = holder.store.descriptor().domain
    for name in ("alice", "bob", "alice"):
        given = await act(holder, alice, {"operation": "founder_address", "name": name})
        assert given.status_code == 200, given.text
        assert given.json() == {"address": f"{domain}/alice"}
    held = await registry.resolve_address_fresh(domain, "alice")
    assert held.did_aw == alice["identity"]
    assert await registry.resolve_address_fresh(domain, "bob") is None


@pytest.mark.asyncio
async def test_revoking_the_founder_ends_the_founding(native_holder):
    """The operator's one remedy for a founder's stolen key: from the
    revocation on, that key is given nothing more of the namespace."""
    holder, alice = await with_an_id(native_holder)
    registry = native_holder.registry
    assert (await act(holder, alice, team("early", keypair()[1]))).status_code == 200
    await revoke_person(
        holder.store,
        registry,
        alice["identity"],
        None,
        registry_origin=registry.registry_url,
    )
    signed = holder.store.audit()
    for body in (
        {"operation": "founder_address", "name": "alice"},
        team("admin", keypair()[1]),
        {"operation": "delivery_origin", "origin": "https://other.example.test"},
        {
            "operation": "organisation_record",
            "record": organisation_record(holder, {"admin": [], "main": []}),
        },
    ):
        refused = await act(holder, alice, body)
        assert code(refused) == "identity_revoked", (body["operation"], refused.text)
    assert holder.store.audit() == signed
    assert await published(holder, registry) is None
