"""Issuance invitations on genuine public DNS/AWID and signed holder HTTP.

Alice, a current person, authorises one person's ID once, when she invites
them. Under the verified-email policy Bob's own signed request and a mailbox
statement from a verifier the issuer pinned complete issuance with no second
approval; under the independent-comparison policy Alice approves the exact
bound request. Bob registers with his own key. Nothing here admits Bob to a
team. (docs/id-certificates.md, "Human issuance and pending registration".)
"""

import asyncio
import base64
import json
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from approval_service.canonical import canonical
from approval_service.encoding import encode
from aweb_key_holder.enrollment import Holder
from aweb_key_holder.http import create_app
from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.id_certificate_request import (
    build_id_certificate_request,
    parse_id_certificate_response,
)
from awid.mailbox_verification import build_mailbox_statement
from awid.signing import sign_message
from awid.team_certificate import decode_team_certificate
from organisation_fixture import (
    admit_person,
    publish_organisation,
    revoke_certificate,
)
from policy_inputs import policy_file
from test_native_review import revoke
from test_native_holder import (
    call,
    commit_identity,
    register_identity,
    register_namespace,
    signature,
)

VERIFIER = "https://verifier.example/api"
BOB = "bob@example.com"


def keypair():
    seed, public = generate_keypair()
    return seed, did_from_public_key(public)


def signer(seed, did):
    return lambda payload: (did, signature(seed, payload))


def holder_with(native_holder, verifiers, *, policy=None):
    old = native_holder.holder
    policy_file(old.human_approval_config, old.store.descriptor().domain, policy)
    return Holder(
        old.store,
        registry=old.registry,
        origin=old.origin,
        human_approval_config=old.human_approval_config,
        mailbox_verifiers=verifiers,
    )


async def current_person(holder, registry):
    seed, key, person = await register_identity(registry)
    issued = await holder.issue_person(person, key)
    own = {
        "seed": seed,
        "key": key,
        "identity": person,
        "chain": [issued["certificate"]],
    }
    await commit_identity(registry, {"id_chain": own["chain"]}, seed, key)
    return own


@pytest_asyncio.fixture
async def world(native_holder):
    verifier = keypair()
    holder = holder_with(native_holder, {VERIFIER: verifier[1]}, policy=None)
    await register_namespace(holder, native_holder.registry)
    alice = await current_person(holder, native_holder.registry)
    await publish_organisation(holder.store, native_holder.registry, {"admin": []})
    return {
        "holder": holder,
        "registry": native_holder.registry,
        "verifier": verifier,
        "alice": alice,
        "certificate": await admin(holder, native_holder.registry, alice, "alice"),
        "native": native_holder,
    }


async def admin(holder, registry, person, alias, *, team="admin"):
    """Admit ``person`` to ``team``; their certificate of it."""
    return await admit_person(
        holder.store,
        registry,
        team,
        person=person["identity"],
        key=person["key"],
        alias=alias,
    )


def client(holder):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(holder)), base_url=holder.origin
    )


async def invite(world, body=None, *, inviter=None, certificate=None):
    """Alice invites Bob as "bob", presenting her admin certificate, unless
    the body, the inviter or the certificate say otherwise."""
    body = dict(body or {"recipient": BOB, "policy": "verified_email"})
    body.setdefault("name", "bob")
    if certificate is None and inviter is None:
        certificate = world["certificate"]
    async with client(world["holder"]) as c:
        if certificate:
            c.headers["X-AWID-Team-Certificate"] = certificate
        return await call(
            c, "/v1/issuance-invitations", body, **(inviter or world["alice"])
        )


async def bob_request(holder, invitation_id, person=None):
    seed, key = person or keypair()
    raw = await build_id_certificate_request(
        request_id=str(uuid.uuid4()),
        invitation_id=invitation_id,
        id=stable_id_from_did_key(key),
        domain=holder.store.descriptor().domain,
        parent={"kind": "namespace", "id": holder.store.descriptor().domain},
        kind="human",
        subject_key=key,
        signer=signer(seed, key),
    )
    return seed, key, raw


async def statement(
    world,
    raw,
    *,
    address=BOB,
    verifier=None,
    audience=None,
    origin=VERIFIER,
    at=None,
    expires_at=None,
):
    at = at or datetime.now(UTC).replace(microsecond=0)
    return await build_mailbox_statement(
        verifier=origin,
        audience=audience or world["holder"].origin,
        request=raw,
        address=address,
        verified_at=at,
        expires_at=expires_at or at + timedelta(hours=24),
        signer=signer(*(verifier or world["verifier"])),
    )


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


async def submit(holder, invitation_id, raw, proof=None, *, name=None):
    body = {"request": b64(raw)}
    if proof is not None:
        body["statement"] = b64(proof)
    if name is not None:
        body["name"] = name
    async with client(holder) as c:
        return await c.post(
            f"/v1/issuance-invitations/{invitation_id}/request", json=body
        )


async def signed_get(holder, path, *, seed, key, identity, chain):
    from datetime import timezone
    import hashlib

    from awid.id_certificates import encode_id_chain_header

    timestamp = datetime.now(timezone.utc).isoformat()
    packet = canonical(
        {
            "v": 2,
            "did_aw": identity,
            "aud": "https://holder.example",
            "method": "GET",
            "path": path,
            "timestamp": timestamp,
            "body_sha256": hashlib.sha256(b"").hexdigest(),
        }
    )
    async with client(holder) as c:
        return await c.get(
            path,
            headers={
                "Authorization": f"DIDKey {key} {sign_message(seed, packet)}",
                "X-AWEB-Timestamp": timestamp,
                "X-AWEB-DID-AW": identity,
                "X-AWEB-Signed-Payload": encode(packet),
                "X-AWID-ID-Chain": encode_id_chain_header(
                    {"v": 1, "type": "aweb.id-chain", "certificates": chain}
                ),
            },
        )


def issued_count(holder):
    return sum(
        1 for row in holder.store.audit() if row["operation"] == "namespace_id_issue"
    )


def code(response):
    return response.json()["error"]["code"]


@pytest.mark.asyncio
async def test_verified_email_issues_bobs_own_request_once_without_a_second_approval(
    world,
):
    holder, registry = world["holder"], world["registry"]
    created = await invite(
        world, {"recipient": " Bob@Example.com ", "policy": "verified_email"}
    )
    assert created.status_code == 201, created.text
    invitation = created.json()
    root = holder.store.descriptor()
    assert {
        k: invitation[k]
        for k in (
            "issuer",
            "domain",
            "parent",
            "kind",
            "recipient",
            "name",
            "policy",
            "verifier",
        )
    } == {
        "issuer": holder.origin,
        "domain": root.domain,
        "parent": {"kind": "namespace", "id": root.domain},
        "kind": "human",
        "recipient": BOB,
        "name": "bob",
        "policy": "verified_email",
        "verifier": VERIFIER,
    }
    before = issued_count(holder)

    seed, key, raw = await bob_request(holder, invitation["invitation_id"])
    proof = await statement(world, raw)
    answer = await submit(holder, invitation["invitation_id"], raw, proof)
    assert answer.status_code == 200, answer.text
    assert answer.json()["state"] == "issued"
    response = base64.urlsafe_b64decode(answer.json()["response"] + "==")
    parsed = parse_id_certificate_response(response, request=raw)
    [leaf] = parsed["chain"]["certificates"]
    assert leaf["certificate"]["id"] == stable_id_from_did_key(key)
    assert leaf["certificate"]["issuer_key"] == root.did_key
    assert issued_count(holder) == before + 1
    [issue] = [
        row for row in holder.store.audit() if row["operation"] == "namespace_id_issue"
    ][-1:]
    assert issue["actor"] == world["alice"]["key"] and issue["approval"] is None

    # A retry of the same bytes gets the original answer, and signs nothing more.
    again = await submit(holder, invitation["invitation_id"], raw, proof)
    assert (
        again.status_code == 200
        and again.json()["response"] == answer.json()["response"]
    )
    assert issued_count(holder) == before + 1

    # Bob registers with his own key: the registry accepts the issued chain.
    await registry.register_did(key, seed)
    await commit_identity(
        registry, {"id_chain": parsed["chain"]["certificates"]}, seed, key
    )

    # Another request on the consumed invitation, even for the same mailbox, signs nothing.
    _, _, other = await bob_request(holder, invitation["invitation_id"])
    refused = await submit(
        holder, invitation["invitation_id"], other, await statement(world, other)
    )
    assert refused.status_code == 409 and code(refused) == "invitation_consumed"
    assert issued_count(holder) == before + 1


@pytest.mark.asyncio
async def test_evidence_that_does_not_bind_this_request_signs_nothing_and_binds_nothing(
    world,
):
    holder = world["holder"]
    invitation = (await invite(world)).json()
    invitation_id = invitation["invitation_id"]
    before = issued_count(holder)
    _, _, raw = await bob_request(holder, invitation_id)
    _, _, mallory = await bob_request(holder, invitation_id)
    untrusted = keypair()
    cases = [
        ("mailbox_verification_required", None),
        (
            "mailbox_address_mismatch",
            await statement(world, raw, address="mallory@example.com"),
        ),
        ("mailbox_request_binding_mismatch", await statement(world, mallory)),
        ("mailbox_invalid_signature", await statement(world, raw, verifier=untrusted)),
        (
            "mailbox_verifier_mismatch",
            await statement(world, raw, origin="https://other-verifier.example"),
        ),
        (
            "mailbox_audience_mismatch",
            await statement(world, raw, audience="https://other-holder.example"),
        ),
        (
            "mailbox_statement_expired",
            await statement(
                world,
                raw,
                at=datetime.now(UTC).replace(microsecond=0) - timedelta(hours=25),
            ),
        ),
    ]
    for expected, proof in cases:
        refused = await submit(holder, invitation_id, raw, proof)
        assert refused.status_code == 403, (expected, refused.text)
        assert code(refused) == expected
    # A forwarded invitation and another key's own evidence complete nothing either.
    refused = await submit(holder, invitation_id, mallory, None)
    assert (
        refused.status_code == 403 and code(refused) == "mailbox_verification_required"
    )
    assert issued_count(holder) == before
    # Nothing was bound: Bob's own evidence still completes the original invitation.
    answer = await submit(holder, invitation_id, raw, await statement(world, raw))
    assert answer.status_code == 200, answer.text


class HeldWriteLock:
    """Another real writer holding the holder's store until ``until``.

    It runs in its own thread with its own connection, as a concurrent holder
    request would, so the holder's own BEGIN IMMEDIATE really waits for it.
    """

    def __init__(self, holder, until):
        self.database = holder.store.directory / "holder.sqlite"
        self.until = until
        self.held = threading.Event()
        self.thread = threading.Thread(target=self._hold)

    def _hold(self):
        db = sqlite3.connect(self.database, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            self.held.set()
            time.sleep(max(0.0, (self.until - datetime.now(UTC)).total_seconds()))
            db.execute("COMMIT")
        finally:
            db.close()

    def __enter__(self):
        self.thread.start()
        assert self.held.wait(5)
        return self

    def __exit__(self, *exc):
        self.thread.join()


@pytest.mark.asyncio
async def test_evidence_that_expires_while_the_holder_waits_signs_nothing(world):
    # The statement is valid when the holder first checks it. It expires while
    # the holder waits for another writer's lock, before the holder signs.
    # Beside it, an otherwise identical statement that stays valid issues once.
    holder = world["holder"]
    for lifetime, issues in ((timedelta(0), False), (timedelta(hours=1), True)):
        invitation = (await invite(world)).json()["invitation_id"]
        _, _, raw = await bob_request(holder, invitation)
        # Start 0.4 s before a whole second, so that the other writer holds
        # the store for about 0.55 s, within the holder's 1 s busy timeout.
        now = datetime.now(UTC)
        await asyncio.sleep(((1_600_000 - now.microsecond) % 1_000_000) / 1_000_000)
        boundary = datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=1)
        proof = await statement(
            world,
            raw,
            at=boundary - timedelta(hours=1),
            expires_at=boundary + lifetime,
        )
        before = issued_count(holder)
        with HeldWriteLock(holder, until=boundary + timedelta(milliseconds=150)):
            answer = await submit(holder, invitation, raw, proof)
        if issues:
            assert answer.status_code == 200, answer.text
            assert answer.json()["state"] == "issued"
            assert issued_count(holder) == before + 1
        else:
            assert answer.status_code == 403, answer.text
            assert code(answer) == "mailbox_statement_expired"
            assert issued_count(holder) == before
            row = holder_invitation(holder, invitation)
            assert row["response"] is None and row["request"] is None


def holder_invitation(holder, invitation_id):
    with holder.store._connection() as db:
        return db.execute(
            "SELECT * FROM issuance_invitations WHERE invitation_id=?",
            (invitation_id,),
        ).fetchone()


@pytest.mark.asyncio
async def test_a_request_that_is_not_for_this_invitation_is_refused(world):
    holder = world["holder"]
    invitation_id = (await invite(world)).json()["invitation_id"]
    seed, key = keypair()
    other_domain = await build_id_certificate_request(
        request_id=str(uuid.uuid4()),
        invitation_id=invitation_id,
        id=stable_id_from_did_key(key),
        domain="other.example",
        parent={"kind": "namespace", "id": "other.example"},
        kind="human",
        subject_key=key,
        signer=signer(seed, key),
    )
    _, _, elsewhere = await bob_request(holder, str(uuid.uuid4()), (seed, key))
    for raw in (other_domain, elsewhere):
        refused = await submit(holder, invitation_id, raw, await statement(world, raw))
        assert (
            refused.status_code == 400 and code(refused) == "request_binding_mismatch"
        )
    refused = await submit(holder, invitation_id, b"{}")
    assert refused.status_code == 400 and code(refused) == "request_invalid"
    unknown = await submit(holder, str(uuid.uuid4()), elsewhere)
    assert unknown.status_code == 404 and code(unknown) == "invitation_unknown"


@pytest.mark.asyncio
async def test_alice_authority_is_established_at_invitation_and_rechecked_at_signing(
    world,
):
    holder, registry = world["holder"], world["registry"]
    stranger_seed, stranger_key, stranger = await register_identity(registry)
    refused = await invite(
        world,
        inviter={
            "seed": stranger_seed,
            "key": stranger_key,
            "identity": stranger,
            "chain": [],
        },
    )
    assert refused.status_code in (401, 403), refused.text

    invitation_id = (await invite(world)).json()["invitation_id"]
    _, _, raw = await bob_request(holder, invitation_id)
    proof = await statement(world, raw)
    await revoke(registry, holder, world["alice"])
    # A holder that read Alice's standing before the revocation may reuse that
    # reading only within the existing 60-second evidence bound; a fresh
    # reading at signing refuses.
    restarted = holder_with(world["native"], {VERIFIER: world["verifier"][1]})
    before = issued_count(restarted)
    refused = await submit(restarted, invitation_id, raw, proof)
    assert refused.status_code in (401, 403), refused.text
    assert issued_count(restarted) == before


@pytest.mark.asyncio
async def test_the_issuer_chooses_the_policy_and_only_a_pinned_verifier(
    world, native_holder
):
    for body, expected in [
        (
            {
                "recipient": BOB,
                "policy": "verified_email",
                "verifier": "https://other-verifier.example",
            },
            "mailbox_verifier_untrusted",
        ),
        (
            {"recipient": "not an address", "policy": "verified_email"},
            "address_invalid",
        ),
        ({"recipient": BOB, "policy": "email"}, "request_invalid"),
        (
            {
                "recipient": BOB,
                "policy": "independent_comparison",
                "verifier": VERIFIER,
            },
            "request_invalid",
        ),
    ]:
        refused = await invite(world, body)
        assert refused.status_code in (400, 403), (body, refused.text)
        assert code(refused) == expected
    unverified = holder_with(native_holder, {}, policy=None)
    world_without = dict(world, holder=unverified)
    refused = await invite(world_without)
    assert refused.status_code == 403 and code(refused) == "mailbox_verifier_untrusted"
    approval = holder_with(
        native_holder, {VERIFIER: world["verifier"][1]}, policy="passkey"
    )
    refused = await invite(dict(world, holder=approval))
    assert refused.status_code == 403 and code(refused) == "human_approval_required"


@pytest.mark.asyncio
async def test_strict_policy_waits_for_alice_to_approve_the_exact_request(world):
    holder, registry = world["holder"], world["registry"]
    created = await invite(
        world, {"recipient": BOB, "policy": "independent_comparison"}
    )
    assert created.status_code == 201, created.text
    invitation_id = created.json()["invitation_id"]
    seed, key, raw = await bob_request(holder, invitation_id)
    before = issued_count(holder)

    # The recipient cannot weaken the policy with mailbox evidence.
    refused = await submit(holder, invitation_id, raw, await statement(world, raw))
    assert refused.status_code == 400 and code(refused) == "policy_requires_comparison"
    pending = await submit(holder, invitation_id, raw)
    assert pending.status_code == 202, pending.text
    request = json.loads(raw)["request"]
    assert pending.json() == {
        "state": "pending",
        "waiting_for": "inviter_comparison",
        "request_id": request["request_id"],
        "subject_key": key,
    }
    assert issued_count(holder) == before

    shown = await signed_get(
        holder, f"/v1/issuance-invitations/{invitation_id}", **world["alice"]
    )
    assert shown.status_code == 200, shown.text
    assert shown.json()["request"] == {
        "request_id": request["request_id"],
        "id": request["id"],
        "subject_key": key,
    }

    other = await current_person(holder, registry)
    before = issued_count(holder)
    async with client(holder) as c:
        # An approval without Alice's certificate of the issuing team signs nothing.
        refused = await call(
            c,
            f"/v1/issuance-invitations/{invitation_id}/approve",
            {"request_id": request["request_id"], "subject_key": key},
            **world["alice"],
        )
        assert refused.status_code == 403 and code(refused) == "issuing_team_required"
        assert issued_count(holder) == before
        c.headers["X-AWID-Team-Certificate"] = world["certificate"]
        approval = {"request_id": request["request_id"], "subject_key": key}
        refused = await call(
            c, f"/v1/issuance-invitations/{invitation_id}/approve", approval, **other
        )
        assert refused.status_code == 403 and code(refused) == "not_the_inviter"
        refused = await call(
            c,
            f"/v1/issuance-invitations/{invitation_id}/approve",
            {"request_id": request["request_id"], "subject_key": keypair()[1]},
            **world["alice"],
        )
        assert refused.status_code == 409 and code(refused) == "request_conflict"
        approved = await call(
            c,
            f"/v1/issuance-invitations/{invitation_id}/approve",
            approval,
            **world["alice"],
        )
        assert approved.status_code == 200, approved.text
    assert issued_count(holder) == before + 1
    answer = await submit(holder, invitation_id, raw)
    assert answer.status_code == 200 and answer.json()["state"] == "issued"
    parsed = parse_id_certificate_response(
        base64.urlsafe_b64decode(answer.json()["response"] + "=="), request=raw
    )
    await registry.register_did(key, seed)
    await commit_identity(
        registry, {"id_chain": parsed["chain"]["certificates"]}, seed, key
    )


@pytest.mark.asyncio
async def test_a_competing_key_voids_a_strict_invitation(world):
    holder = world["holder"]
    invitation_id = (
        await invite(world, {"recipient": BOB, "policy": "independent_comparison"})
    ).json()["invitation_id"]
    _, _, raw = await bob_request(holder, invitation_id)
    assert (await submit(holder, invitation_id, raw)).status_code == 202
    _, _, competing = await bob_request(holder, invitation_id)
    refused = await submit(holder, invitation_id, competing)
    assert refused.status_code == 410 and code(refused) == "invitation_void"
    refused = await submit(holder, invitation_id, raw)
    assert refused.status_code == 410 and code(refused) == "invitation_void"


def test_a_version_6_store_migrates_to_issuance_invitations_with_keys_and_audit_unchanged(
    tmp_path,
):
    import sqlite3

    from aweb_key_holder.keys import KeyStore, Refused

    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    descriptor, audit = store.descriptor(), store.audit()
    from legacy_schema import remove_issuance_invitations

    with sqlite3.connect(store.directory / "holder.sqlite") as db:
        remove_issuance_invitations(db)
        db.execute("PRAGMA user_version=6")
    with pytest.raises(Refused, match="schema_unavailable"):
        KeyStore.open(store.directory)
    store.migrate()
    reopened = KeyStore.open(store.directory)
    assert reopened.descriptor() == descriptor and reopened.audit() == audit
    with reopened._connection() as db:
        assert (
            db.execute("SELECT count(*) FROM issuance_invitations").fetchone()[0] == 0
        )


@pytest.mark.asyncio
async def test_a_retired_inviter_signs_nothing_more(native_holder):
    from test_native_review import first_person

    alice, _, _, _ = await first_person(native_holder, activate=True)
    verifier = keypair()
    holder = holder_with(native_holder, {VERIFIER: verifier[1]}, policy=None)
    await publish_organisation(holder.store, native_holder.registry, {"admin": []})
    world = {
        "holder": holder,
        "registry": native_holder.registry,
        "verifier": verifier,
        "alice": alice,
        "certificate": await admin(holder, native_holder.registry, alice, "alice"),
    }
    invitation_id = (await invite(world)).json()["invitation_id"]
    _, _, raw = await bob_request(holder, invitation_id)
    proof = await statement(world, raw)
    holder.store.retire_person(alice["identity"])
    before = issued_count(holder)
    refused = await submit(holder, invitation_id, raw, proof)
    assert refused.status_code == 403 and code(refused) == "person_retired"
    assert issued_count(holder) == before


@pytest.mark.asyncio
async def test_a_verifier_the_issuer_no_longer_trusts_completes_nothing(world):
    invitation_id = (await invite(world)).json()["invitation_id"]
    _, _, raw = await bob_request(world["holder"], invitation_id)
    proof = await statement(world, raw)
    for verifiers in ({}, {VERIFIER: keypair()[1]}):
        restarted = holder_with(world["native"], verifiers)
        before = issued_count(restarted)
        refused = await submit(restarted, invitation_id, raw, proof)
        assert (
            refused.status_code == 403 and code(refused) == "mailbox_verifier_untrusted"
        )
        assert issued_count(restarted) == before


@pytest.mark.parametrize(
    "pin",
    [
        "https://verifier.example/api/=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "https://verifier.example/api?x=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "https://Verifier.example/api=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "https://verifier.example=not-a-key",
        "https://verifier.example",
    ],
)
def test_the_holder_refuses_a_malformed_verifier_pin_before_listening(tmp_path, pin):
    import subprocess
    import sys

    from aweb_key_holder.keys import KeyStore

    state = tmp_path / "private"
    KeyStore.create(state, organisation="example.test")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "aweb_key_holder.cli",
            "--state",
            str(state),
            "--registry-origin",
            "https://registry.example",
            "--origin",
            "https://holder.example",
            "--mailbox-verifier",
            pin,
            "serve",
            "--port",
            "0",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == 1, result.stderr
    assert json.loads(result.stderr) == {"error": "mailbox_verifier_invalid"}


# A person's address at issuance (docs/id-certificates.md).


async def issued(world, invitation_id, *, name=None):
    """Bob's request, issued under verified email; his seed, key and bytes."""
    holder = world["holder"]
    seed, key, raw = await bob_request(holder, invitation_id)
    answer = await submit(
        holder, invitation_id, raw, await statement(world, raw), name=name
    )
    assert answer.status_code == 200, answer.text
    parsed = parse_id_certificate_response(
        base64.urlsafe_b64decode(answer.json()["response"] + "=="), request=raw
    )
    return seed, key, raw, parsed["chain"]["certificates"]


async def register(registry, seed, key, chain):
    await registry.register_did(key, seed)
    await commit_identity(registry, {"id_chain": chain}, seed, key)


async def address(holder, invitation_id, seed, key, *, name=None):
    """The issued person asks for their address, signing with their own key."""
    async with client(holder) as c:
        return await call(
            c,
            f"/v1/issuance-invitations/{invitation_id}/address",
            {} if name is None else {"name": name},
            seed=seed,
            key=key,
            identity=stable_id_from_did_key(key),
            chain=[],
        )


async def hold(world, name, identity, key):
    """Another identity holds ``name`` in the organisation's namespace."""
    holder = world["holder"]
    root = holder.store.descriptor()
    await holder._controller(
        root,
        "address_register",
        actor="operator",
        name=name,
        did_aw=identity,
        current_did_key=key,
    )


def address_count(holder):
    return sum(
        1 for row in holder.store.audit() if row["operation"] == "address_register"
    )


@pytest.mark.asyncio
async def test_bob_ends_registered_with_his_address_read_back_from_the_registry(
    world,
):
    holder, registry = world["holder"], world["registry"]
    domain = holder.store.descriptor().domain
    invitation_id = (await invite(world)).json()["invitation_id"]
    seed, key, raw, chain = await issued(world, invitation_id)
    bob = stable_id_from_did_key(key)

    # Before Bob registers his ID there is nothing to give an address to.
    early = await address(holder, invitation_id, seed, key)
    assert early.status_code == 409 and code(early) == "id_not_registered"
    assert address_count(holder) == 0
    assert await registry.resolve_address_fresh(domain, "bob") is None

    await register(registry, seed, key, chain)
    done = await address(holder, invitation_id, seed, key)
    assert done.status_code == 200, done.text
    assert done.json() == {"address": f"{domain}/bob"}
    held = await registry.resolve_address_fresh(domain, "bob")
    assert (held.did_aw, held.current_did_key) == (bob, key)
    assert held.identity_custody == "self"

    # A retry answers the same address and signs nothing more, whatever name
    # it asks for: the name is fixed once the address is registered.
    signed = address_count(holder)
    again = await address(holder, invitation_id, seed, key, name="robert")
    assert again.status_code == 200 and again.json() == done.json()
    assert address_count(holder) == signed
    assert await registry.resolve_address_fresh(domain, "robert") is None

    shown = await signed_get(
        holder, f"/v1/issuance-invitations/{invitation_id}", **world["alice"]
    )
    assert shown.json()["name"] == "bob"
    assert shown.json()["address"] == f"{domain}/bob"

    # Only the person the invitation issued asks for its address.
    other_seed, other_key = keypair()
    refused = await address(holder, invitation_id, other_seed, other_key)
    assert refused.status_code == 403 and code(refused) == "not_the_subject"
    refused = await address(
        holder, invitation_id, world["alice"]["seed"], world["alice"]["key"]
    )
    assert refused.status_code == 403 and code(refused) == "not_the_subject"


@pytest.mark.asyncio
async def test_a_name_an_agent_or_a_person_holds_is_refused_before_anything_is_signed(
    world,
):
    holder, registry = world["holder"], world["registry"]
    agent_seed, agent_key, agent = await register_identity(registry)
    await hold(world, "helper", agent, agent_key)
    # A person's name: Carol was issued here and holds "Carol", in another case.
    carol_invitation = (
        await invite(
            world,
            {
                "recipient": "carol@example.com",
                "policy": "verified_email",
                "name": "carol",
            },
        )
    ).json()["invitation_id"]
    seed, key, raw = await bob_request(holder, carol_invitation)
    answer = await submit(
        holder,
        carol_invitation,
        raw,
        await statement(world, raw, address="carol@example.com"),
    )
    chain = parse_id_certificate_response(
        base64.urlsafe_b64decode(answer.json()["response"] + "=="), request=raw
    )["chain"]["certificates"]
    await register(registry, seed, key, chain)
    assert (await address(holder, carol_invitation, seed, key)).status_code == 200

    before = issued_count(holder)
    for name in ("helper", "carol"):
        refused = await invite(
            world, {"recipient": BOB, "policy": "verified_email", "name": name}
        )
        assert refused.status_code == 409 and code(refused) == "name_taken", name

    # A name taken after the invitation was made refuses Bob's request before
    # his certificate is signed, and binds nothing.
    invitation_id = (await invite(world)).json()["invitation_id"]
    late_seed, late_key, late = await register_identity(registry)
    await hold(world, "bob", late, late_key)
    seed, key, raw = await bob_request(holder, invitation_id)
    proof = await statement(world, raw)
    refused = await submit(holder, invitation_id, raw, proof)
    assert refused.status_code == 409 and code(refused) == "name_taken"
    assert issued_count(holder) == before
    # Bob confirms a free name, and the same invitation completes with it.
    answer = await submit(holder, invitation_id, raw, proof, name="bob2")
    assert answer.status_code == 200, answer.text
    chain = parse_id_certificate_response(
        base64.urlsafe_b64decode(answer.json()["response"] + "=="), request=raw
    )["chain"]["certificates"]
    await register(registry, seed, key, chain)
    done = await address(holder, invitation_id, seed, key)
    domain = holder.store.descriptor().domain
    assert done.status_code == 200 and done.json() == {"address": f"{domain}/bob2"}


@pytest.mark.asyncio
async def test_a_name_lost_at_the_write_leaves_no_address_until_bob_confirms_another(
    world,
):
    holder, registry = world["holder"], world["registry"]
    domain = holder.store.descriptor().domain
    invitation_id = (await invite(world)).json()["invitation_id"]
    seed, key, raw, chain = await issued(world, invitation_id)
    await register(registry, seed, key, chain)
    other_seed, other_key, other = await register_identity(registry)
    await hold(world, "bob", other, other_key)

    refused = await address(holder, invitation_id, seed, key)
    assert refused.status_code == 409 and code(refused) == "name_taken"
    assert (await registry.resolve_address_fresh(domain, "bob")).did_aw == other
    done = await address(holder, invitation_id, seed, key, name="bob-b")
    assert done.status_code == 200 and done.json() == {"address": f"{domain}/bob-b"}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["Bob", "bob smith", "", "-bob", "b" * 65, 7])
async def test_a_name_outside_the_lower_case_alias_profile_is_refused(world, name):
    refused = await invite(
        world, {"recipient": BOB, "policy": "verified_email", "name": name}
    )
    assert refused.status_code == 400 and code(refused) == "name_invalid"


@pytest.mark.asyncio
async def test_an_invitation_without_a_name_is_refused(world):
    async with client(world["holder"]) as c:
        c.headers["X-AWID-Team-Certificate"] = world["certificate"]
        refused = await call(
            c,
            "/v1/issuance-invitations",
            {"recipient": BOB, "policy": "verified_email"},
            **world["alice"],
        )
    assert refused.status_code == 400 and code(refused) == "request_invalid"


@pytest.mark.asyncio
async def test_only_a_member_of_the_team_that_holds_issuing_may_invite(world):
    holder, registry = world["holder"], world["registry"]
    # Dave is a current person of the domain, and in no team: the old rule
    # ("any current person of the domain may invite") let him invite.
    dave = await current_person(holder, registry)
    refused = await invite(world, inviter=dave)
    assert refused.status_code == 403 and code(refused) == "issuing_team_required"
    # Alice's certificate does not serve Dave.
    refused = await invite(world, inviter=dave, certificate=world["certificate"])
    assert refused.status_code == 403 and code(refused) == "issuing_team_required"
    # Admitted to the admin team, he may.
    certificate = await admin(holder, registry, dave, "dave")
    created = await invite(world, inviter=dave, certificate=certificate)
    assert created.status_code == 201, created.text
    with holder.store._connection() as db:
        row = db.execute(
            "SELECT * FROM issuance_invitations WHERE invitation_id=?",
            (created.json()["invitation_id"],),
        ).fetchone()
    domain = holder.store.descriptor().domain
    assert (row["inviter"], row["authorising_team"]) == (
        dave["identity"],
        f"admin:{domain}",
    )
    assert row["inviter_certificate"] == certificate


@pytest.mark.asyncio
async def test_the_organisation_record_names_the_team_that_holds_issuing(world):
    holder, registry = world["holder"], world["registry"]
    await publish_organisation(
        holder.store, registry, {"admin": [], "people": ["people.issue"]}
    )
    # The admin team no longer holds the operation.
    refused = await invite(world)
    assert refused.status_code == 403 and code(refused) == "issuing_team_required"
    certificate = await admin(holder, registry, world["alice"], "alice", team="people")
    created = await invite(world, certificate=certificate)
    assert created.status_code == 201, created.text


@pytest.mark.asyncio
async def test_an_inviter_who_left_the_issuing_team_signs_nothing_more(world):
    holder, registry = world["holder"], world["registry"]
    invitation_id = (await invite(world)).json()["invitation_id"]
    _, _, raw = await bob_request(holder, invitation_id)
    proof = await statement(world, raw)
    await revoke_certificate(
        holder.store,
        registry,
        "admin",
        decode_team_certificate(world["certificate"])["certificate_id"],
    )
    before = issued_count(holder)
    refused = await submit(holder, invitation_id, raw, proof)
    assert refused.status_code == 403 and code(refused) == "issuing_team_required"
    assert issued_count(holder) == before


@pytest.mark.asyncio
async def test_a_registration_whose_answer_was_lost_is_the_only_address(world):
    """The registry holds bob but the holder's row never learned it: a later
    call asking for another name finishes bob, and the ID holds one address."""
    holder, registry = world["holder"], world["registry"]
    root = holder.store.descriptor()
    invitation_id = (await invite(world)).json()["invitation_id"]
    seed, key, raw, chain = await issued(world, invitation_id)
    await register(registry, seed, key, chain)
    identity = stable_id_from_did_key(key)
    # The state a holder that stopped after the registry's write leaves.
    await hold(world, "bob", identity, key)
    with holder.store._connection() as db, db:
        db.execute(
            "UPDATE issuance_invitations SET registering='bob' WHERE invitation_id=?",
            (invitation_id,),
        )
    done = await address(holder, invitation_id, seed, key, name="robert")
    assert done.status_code == 200 and done.json() == {"address": f"{root.domain}/bob"}
    assert await registry.resolve_address_fresh(root.domain, "robert") is None
    held = await holder._controller(
        root, "address_holders_read", actor="test", name="robert"
    )
    assert held["addresses"] == []


@pytest.mark.asyncio
async def test_a_refused_name_is_released_and_only_then_replaced(world):
    holder, registry = world["holder"], world["registry"]
    root = holder.store.descriptor()
    invitation_id = (await invite(world)).json()["invitation_id"]
    seed, key, raw, chain = await issued(world, invitation_id)
    await register(registry, seed, key, chain)
    other_seed, other_key = keypair()
    await registry.register_did(other_key, other_seed)
    await hold(world, "bob", stable_id_from_did_key(other_key), other_key)
    refused = await address(holder, invitation_id, seed, key)
    assert refused.status_code == 409 and code(refused) == "name_taken"
    done = await address(holder, invitation_id, seed, key, name="robert")
    assert done.json() == {"address": f"{root.domain}/robert"}
    again = await address(holder, invitation_id, seed, key, name="bobby")
    assert again.json() == {"address": f"{root.domain}/robert"}


@pytest.mark.asyncio
async def test_an_inviter_whose_certificate_was_reissued_approves_with_the_new_one(
    world,
):
    holder, registry = world["holder"], world["registry"]
    body = {"recipient": BOB, "policy": "independent_comparison"}
    invitation_id = (await invite(world, body)).json()["invitation_id"]
    _, key, raw = await bob_request(holder, invitation_id)
    pending = await submit(holder, invitation_id, raw)
    assert pending.status_code == 202
    old = world["certificate"]
    await revoke_certificate(
        holder.store,
        registry,
        "admin",
        decode_team_certificate(old)["certificate_id"],
    )
    new = await admin(holder, registry, world["alice"], "alice")
    approval = {"request_id": pending.json()["request_id"], "subject_key": key}
    path = f"/v1/issuance-invitations/{invitation_id}/approve"
    async with client(holder) as c:
        c.headers["X-AWID-Team-Certificate"] = old
        refused = await call(c, path, approval, **world["alice"])
        assert refused.status_code == 403 and code(refused) == "issuing_team_required"
        c.headers["X-AWID-Team-Certificate"] = new
        approved = await call(c, path, approval, **world["alice"])
    assert approved.status_code == 200, approved.text
    with holder.store._connection() as db:
        row = db.execute(
            "SELECT inviter_certificate FROM issuance_invitations WHERE invitation_id=?",
            (invitation_id,),
        ).fetchone()
    assert row["inviter_certificate"] == new


@pytest.mark.asyncio
async def test_a_domain_with_no_published_organisation_issues_no_one(native_holder):
    verifier = keypair()
    holder = holder_with(native_holder, {VERIFIER: verifier[1]}, policy=None)
    await register_namespace(holder, native_holder.registry)
    alice = await current_person(holder, native_holder.registry)
    world = {"holder": holder, "alice": alice, "certificate": ""}
    refused = await invite(world)
    assert refused.status_code == 409 and code(refused) == "organisation_unpublished"


def test_a_version_7_store_gains_names_and_voids_its_open_invitations(tmp_path):
    import sqlite3

    from aweb_key_holder.keys import KeyStore, Refused

    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    columns = (
        "name",
        "authorising_team",
        "inviter_certificate",
        "address",
        "registering",
    )
    with sqlite3.connect(store.directory / "holder.sqlite") as db:
        for column in columns:
            db.execute(f"ALTER TABLE issuance_invitations DROP COLUMN {column}")
        for invitation_id, request, response in (
            ("open", None, None),
            ("issued", b"request", b"response"),
        ):
            db.execute(
                "INSERT INTO issuance_invitations (invitation_id, recipient, policy, "
                "inviter, inviter_key, inviter_chain, created_at, expires_at, "
                "request, response) VALUES (?, 'bob@example.com', "
                "'independent_comparison', 'did:aw:a', 'did:key:a', '[]', 1, 2, ?, ?)",
                (invitation_id, request, response),
            )
        db.execute("PRAGMA user_version=7")
    with pytest.raises(Refused, match="schema_unavailable"):
        KeyStore.open(store.directory)
    store.migrate()
    with KeyStore.open(store.directory)._connection() as db:
        rows = {
            row["invitation_id"]: row
            for row in db.execute("SELECT * FROM issuance_invitations")
        }
    assert rows["open"]["void"] == 1 and rows["issued"]["void"] == 0
    assert all(rows["issued"][column] is None for column in columns)
