"""A permanent agent's ID and address through the key holder: one act, on real
DNS and AWID and the holder's signed HTTP.

docs/human-approval-architecture.md, "The key holder": the agent's own key
signs the claim, an admin asks, the holder countersigns, and the registry
takes both or neither.
"""

import base64
import json
from datetime import UTC, datetime

import httpx
import pytest
from approval_service.grading import EnrollmentGrading
from aweb_key_holder.enrollment import Holder
from aweb_key_holder.keys import Refused
from awid.atomic_claim import (
    ATOMIC_ADDRESS_CLAIM_OPERATION,
    AtomicAddressClaimFields,
    atomic_address_claim_identity_canonical,
)
from awid.log import identity_state_hash, log_entry_payload
from awid.registry import RegistryClient
from awid.signing import sign_message
from organisation_fixture import admit_person, organisation_record
from test_founding import act, someone, team, with_an_id
from test_issuance_invitations import code

ACT = "address_claim"


async def with_an_admin(native_holder):
    """A founded organisation, and its founder with their admin certificate
    and one of main."""
    holder, alice = await with_an_id(native_holder)
    registry, root = native_holder.registry, holder.store.descriptor()
    assert (
        await act(holder, alice, {"operation": "founder_address", "name": "alice"})
    ).status_code == 200
    certificates = {}
    for name in ("admin", "main"):
        key = holder.store.create_team_key(name)
        assert (await act(holder, alice, team(name, key.did_key))).status_code == 200
        certificates[name] = await admit_person(
            holder.store,
            registry,
            name,
            person=alice["identity"],
            key=alice["key"],
            alias="alice",
            address=f"{root.domain}/alice",
        )
    record = organisation_record(holder, {"admin": [], "main": []})
    first = await act(
        holder, alice, {"operation": "organisation_record", "record": record}
    )
    assert first.status_code == 200, first.text
    with holder.store._connection() as db:
        [certificate] = db.execute("SELECT certificate FROM founding").fetchone()
    alice["chain"] = [json.loads(certificate)]
    return holder, alice, certificates


def claim_of(holder, agent, name, **changed):
    """``agent``'s claim of ``name``, signed with its own key."""
    root, now = holder.store.descriptor(), datetime.now(UTC)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    fields = AtomicAddressClaimFields(
        ATOMIC_ADDRESS_CLAIM_OPERATION,
        root.domain,
        name,
        agent["identity"],
        agent["key"],
        holder.registry.registry_url,
        stamp,
        False,
        changed.get("identity_custody", "self"),
        changed.get("namespace_custody", "self"),
    )
    entry = dict(
        did_aw=agent["identity"],
        seq=1,
        operation="register_did",
        previous_did_key=None,
        new_did_key=agent["key"],
        prev_entry_hash=None,
        state_hash=identity_state_hash(
            did_aw=agent["identity"], current_did_key=agent["key"]
        ),
        authorized_by=agent["key"],
        timestamp=stamp,
    )
    return {
        "operation": ACT,
        "address_name": name,
        "did_aw": agent["identity"],
        "current_did_key": agent["key"],
        "timestamp": stamp,
        "identity_custody": fields.identity_custody,
        "namespace_custody": fields.namespace_custody,
        "identity_signature": sign_message(
            agent["seed"], atomic_address_claim_identity_canonical(fields)
        ),
        "did_log_proof": {
            **entry,
            "signature": sign_message(agent["seed"], log_entry_payload(**entry)),
        },
    }


@pytest.mark.asyncio
async def test_an_admin_claims_an_agents_id_and_address_in_one_act(native_holder):
    holder, alice, certificates = await with_an_admin(native_holder)
    registry, domain = native_holder.registry, holder.store.descriptor().domain
    keeper = someone()

    # Somebody in a team that is not the admin team, and nobody at all.
    signed = holder.store.audit()
    for certificate in (certificates["main"], ""):
        refused = await act(
            holder, alice, claim_of(holder, keeper, "keeper"), certificate=certificate
        )
        assert code(refused) == "issuing_team_required", refused.text
    assert holder.store.audit() == signed

    for _again in range(2):
        # The same claim after a lost answer: another time, the same agent.
        given = await act(
            holder,
            alice,
            claim_of(holder, keeper, "keeper"),
            certificate=certificates["admin"],
        )
        assert given.status_code == 200, given.text
        assert given.json() == {"address": f"{domain}/keeper"}
    held = await registry.resolve_address_fresh(domain, "keeper")
    assert (held.did_aw, held.current_did_key) == (keeper["identity"], keeper["key"])
    assert held.identity_custody == "self"
    # The holder signed the claim, once, and no certificate for the agent.
    acts = [row["operation"] for row in holder.store.audit()]
    assert acts.count(ACT) == 1
    assert acts.count("namespace_id_issue") == 1  # the founder's
    current = await registry.resolve_key_fresh(keeper["identity"])
    assert current.id_tree is None or not current.id_tree.enrolled


@pytest.mark.asyncio
async def test_what_an_agents_claim_may_not_be(native_holder):
    holder, alice, certificates = await with_an_admin(native_holder)
    registry, domain = native_holder.registry, holder.store.descriptor().domain
    keeper, other = someone(), someone()

    async def claim(body):
        return await act(holder, alice, body, certificate=certificates["admin"])

    signed = holder.store.audit()
    # A name somebody holds, in any case; the founder's own ID, a person's.
    assert code(await claim(claim_of(holder, keeper, "alice"))) == "name_taken"
    assert code(await claim(claim_of(holder, keeper, "Keeper"))) == "name_invalid"
    refused = await claim(claim_of(holder, alice, "second"))
    assert refused.status_code == 409 and code(refused) == "id_already_registered"
    # A custody that is not the agent's own, and a claim it did not sign.
    hosted = claim_of(
        holder,
        keeper,
        "keeper",
        identity_custody="hosted_custodial",
        namespace_custody="hosted_custodial",
    )
    assert code(await claim(hosted)) == "request_invalid"
    forged = claim_of(holder, keeper, "keeper")
    forged["identity_signature"] = base64.b64encode(bytes(64)).decode().rstrip("=")
    assert code(await claim(forged)) == "request_invalid"
    renamed = {**claim_of(holder, keeper, "keeper"), "address_name": "another"}
    assert code(await claim(renamed)) == "request_invalid"
    assert [
        row
        for row in holder.store.audit()
        if row not in signed and row["operation"] == ACT
    ] == []
    # None of them made the ID an agent's.
    with holder.store._connection() as db:
        assert db.execute("SELECT count(*) FROM agent_claims").fetchone()[0] == 0

    # An ID that has another address already keeps it and gets no other.
    assert (await claim(claim_of(holder, keeper, "keeper"))).status_code == 200
    refused = await claim(claim_of(holder, keeper, "spare"))
    assert code(refused) == "id_already_registered", refused.text
    assert await registry.resolve_address_fresh(domain, "spare") is None

    # One ID is not an agent's and then a person's, nor the other way round,
    # also before the registry holds it.
    with holder.store._connection() as db, db:
        with pytest.raises(Refused, match="id_is_an_agents"):
            holder._check_enrollment_available(db, keeper["identity"])
        holder._issue_person_certificate(
            db, other["identity"], other["key"], actor="test"
        )
    refused = await claim(claim_of(holder, other, "other"))
    assert code(refused) == "id_already_registered", refused.text


@pytest.mark.asyncio
async def test_a_founding_claims_no_agent(native_holder):
    holder, alice = await with_an_id(native_holder)
    refused = await act(holder, alice, claim_of(holder, someone(), "keeper"))
    assert refused.status_code == 409, refused.text
    assert code(refused) == "organisation_unpublished"


@pytest.mark.asyncio
async def test_a_claim_whose_answer_was_lost_is_made_again(native_holder):
    """The registry took the claim, or it did not; the holder knows neither."""
    holder, alice, certificates = await with_an_admin(native_holder)
    registry = native_holder.registry
    keeper = someone()

    class Lost(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            response = await registry.transport.handle_async_request(request)
            if request.url.path.endswith("/addresses/claims"):
                await response.aread()
                raise httpx.ReadError("lost")
            return response

    holder.registry = RegistryClient(registry.registry_url, transport=Lost())
    body = claim_of(holder, keeper, "keeper")
    refused = await act(holder, alice, body, certificate=certificates["admin"])
    assert (refused.status_code, code(refused)) == (503, "status_unavailable")
    holder.registry = registry
    given = await act(
        holder,
        alice,
        claim_of(holder, keeper, "keeper"),
        certificate=certificates["admin"],
    )
    assert given.status_code == 200, given.text


@pytest.mark.asyncio
async def test_an_agents_id_is_no_persons_where_approval_is_required(native_holder):
    """The other lane that signs a person's ID: an organisation with a human
    approval configured. A claimed agent is registered and has no ID
    certificate yet, so only the holder's own record stops it."""
    holder, alice, certificates = await with_an_admin(native_holder)
    keeper = someone()
    given = await act(
        holder,
        alice,
        claim_of(holder, keeper, "keeper"),
        certificate=certificates["admin"],
    )
    assert given.status_code == 200, given.text
    # The fixture's own holder, whose policy requires an approval.
    approving = Holder(
        holder.store,
        registry=native_holder.registry,
        origin=holder.origin,
        human_approval_config=native_holder.holder.human_approval_config,
        approval_origin="https://approval.example",
        rp_id="approval.example",
        grading=EnrollmentGrading("passkey_only", None),
    )
    signed = holder.store.audit()
    with pytest.raises(Refused, match="id_is_an_agents"):
        await approving.bootstrap(keeper["identity"], keeper["key"])
    after = [row for row in holder.store.audit() if row not in signed]
    assert "namespace_id_issue" not in [row["operation"] for row in after]
