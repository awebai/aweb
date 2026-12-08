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
    return {
        "holder": holder,
        "registry": native_holder.registry,
        "verifier": verifier,
        "alice": alice,
        "native": native_holder,
    }


def client(holder):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(holder)), base_url=holder.origin
    )


async def invite(world, body=None, *, inviter=None):
    async with client(world["holder"]) as c:
        return await call(
            c,
            "/v1/issuance-invitations",
            body
            if body is not None
            else {"recipient": BOB, "policy": "verified_email"},
            **(inviter or world["alice"]),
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


async def submit(holder, invitation_id, raw, proof=None):
    body = {"request": b64(raw)}
    if proof is not None:
        body["statement"] = b64(proof)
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
            "policy",
            "verifier",
        )
    } == {
        "issuer": holder.origin,
        "domain": root.domain,
        "parent": {"kind": "namespace", "id": root.domain},
        "kind": "human",
        "recipient": BOB,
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
    world = {
        "holder": holder,
        "registry": native_holder.registry,
        "verifier": verifier,
        "alice": alice,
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
