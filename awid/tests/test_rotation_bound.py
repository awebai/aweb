"""An identity rotates its key at most 128 times, and that worst chain is readable.

The key history is served whole, so its bound is what keeps every chain's
status answer inside the size its readers accept.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import threading

import httpx
import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid import id_certificates
from awid.did import did_key_from_signing_key, stable_id_from_did_key
from awid.federation_errors import FederationAuthorityError
from awid.id_certificates import (
    ID_CHAIN_MAX_DEPTH,
    ID_KEY_ROTATIONS_MAX,
    ID_STATUS_MAX_BYTES,
    IDChainEvidence,
    check_id_chain,
    id_certificate_signing_bytes,
    status_request,
    verify_id_chain,
)
from awid.ratelimit import NoOpRateLimiter
from awid.registry import RegistryClient
from id_tree_support import DOMAIN, ORIGIN, Tree, did_key, seed
from identity_support import register_identity, request_rotation


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    # The identity's daily allowance is not under test here.
    clocked_client.app.state.rate_limiter = NoOpRateLimiter()
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    return tree


class Holder:
    """An identity of this test's own, which knows its current key."""

    def __init__(self):
        self.key = bytes(SigningKey.generate())
        self.did_aw = stable_id_from_did_key(self.did_key)

    @property
    def did_key(self):
        return did_key_from_signing_key(self.key)

    async def rotate(self, client):
        new = bytes(SigningKey.generate())
        answer = await request_rotation(
            client,
            self.key,
            self.did_aw,
            self.did_key,
            did_key_from_signing_key(new),
        )
        if answer.status_code == 200:
            self.key = new
        return answer


def _certificate(holder, parent, *, kind):
    """``holder``'s certificate under ``parent``, or under the root for None."""
    fields = {
        "v": 1,
        "type": "aweb.id-certificate",
        "id": holder.did_aw,
        "domain": DOMAIN,
        "parent": {"kind": "namespace", "id": DOMAIN}
        if parent is None
        else {"kind": "identity", "id": parent.did_aw},
        "kind": kind,
        "issuer_key": did_key("root") if parent is None else parent.did_key,
        "issued_at": "2026-10-26T00:00:00Z",
    }
    key = seed("root") if parent is None else parent.key
    signature = SigningKey(key).sign(id_certificate_signing_bytes(fields)).signature
    encoded = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return {"certificate": fields, "signature": encoded}


async def _chain(tree, *, depth, rotations):
    """A person and the agents under them, each rotated ``rotations`` times."""
    registry = RegistryClient(
        ORIGIN, transport=httpx.ASGITransport(app=tree.client.app)
    )
    holders, certificates = [], []
    try:
        for _ in range(depth):
            holder = Holder()
            await register_identity(tree.client, holder.key, holder.did_key)
            parent = holders[-1] if holders else None
            kind = "human" if parent is None else "agent"
            certificates.append(_certificate(holder, parent, kind=kind))
            holders.append(holder)

            def signer(payload, holder=holder):
                return holder.did_key, SigningKey(holder.key).sign(payload).signature

            await registry.register_id_certificate(
                {
                    "v": 1,
                    "type": "aweb.id-chain",
                    "certificates": list(certificates),
                },
                signer=signer,
                expected_head=None,
                invitation_id=None,
            )
    finally:
        await registry.aclose()
    for holder in holders:
        for _ in range(rotations):
            rotated = await holder.rotate(tree.client)
            assert rotated.status_code == 200, rotated.text
    return holders, certificates


async def _status(tree, holders, certificates):
    bundle = {"v": 1, "type": "aweb.id-chain", "certificates": certificates}
    subject = {"id": holders[-1].did_aw, "did_key": holders[-1].did_key}
    answer = await tree.client.post(
        "/v1/id-certificates/status", json=status_request(bundle, subject)
    )
    return bundle, subject, answer


def _evidence(status):
    authority = {
        "domain": DOMAIN,
        "dns_name": f"_awid.{DOMAIN}",
        "inherited": False,
        "controller_key": did_key("root"),
    }
    return IDChainEvidence(status, authority, 0)


def _verify(bundle, subject, status):
    return verify_id_chain(
        bundle, subject=subject, evidence=_evidence(status), domain=DOMAIN
    )


@pytest.mark.asyncio
async def test_an_identity_rotates_to_the_bound_and_no_further(tree):
    holder = Holder()
    await register_identity(tree.client, holder.key, holder.did_key)

    remaining = []
    for _ in range(ID_KEY_ROTATIONS_MAX):
        rotated = await holder.rotate(tree.client)
        assert rotated.status_code == 200, rotated.text
        remaining.append(rotated.json()["rotations_remaining"])
    last_key = holder.did_key
    refused = await holder.rotate(tree.client)

    assert remaining == list(range(ID_KEY_ROTATIONS_MAX - 1, -1, -1))
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "rotation_limit_reached"
    key = await tree.client.get(f"/v1/did/{holder.did_aw}/key")
    assert key.json()["current_did_key"] == last_key


@pytest.mark.asyncio
async def test_the_deepest_chain_at_the_bound_is_answered_and_verifies(tree):
    holders, certificates = await _chain(
        tree, depth=ID_CHAIN_MAX_DEPTH, rotations=ID_KEY_ROTATIONS_MAX
    )

    bundle, subject, answer = await _status(tree, holders, certificates)

    assert answer.status_code == 200, answer.text
    assert len(answer.content) < ID_STATUS_MAX_BYTES * 3 // 4
    result = _verify(bundle, subject, answer.json())
    assert (result["reason"], result["human_id"]) == ("verified", holders[0].did_aw)


@pytest.mark.asyncio
async def test_a_history_verified_before_vouches_for_no_other(tree):
    """The verifier keeps what it verified: exactly that history, of that ID."""
    holders, certificates = await _chain(tree, depth=2, rotations=2)
    bundle, subject, answer = await _status(tree, holders, certificates)
    status = answer.json()
    assert _verify(bundle, subject, status)["reason"] == "verified"

    def changed(change):
        other = copy.deepcopy(status)
        change(other["identities"])
        return _verify(bundle, subject, other)["reason"]

    def forge_a_signature(rows):
        first, second, *_ = rows[0]["key_history"]
        second["entry"]["signature"] = first["entry"]["signature"]

    def drop_the_last_entry(rows):
        rows[0]["key_history"].pop()

    def move_a_witness(rows):
        rows[0]["key_history"][0]["registered_at"] = "not a time"

    def swap_two_ids_histories(rows):
        a, b = rows[0], rows[1]
        a["key_history"], b["key_history"] = b["key_history"], a["key_history"]

    for change in (
        forge_a_signature,
        drop_the_last_entry,
        move_a_witness,
        swap_two_ids_histories,
    ):
        # Twice: a refusal is not remembered either.
        for _ in range(2):
            assert changed(change) == "evidence_unavailable", change.__name__
    assert _verify(bundle, subject, status)["reason"] == "verified"

    # The verifier refuses a borrowed history for more than one reason, so the
    # memory is asked itself: what one ID's entries proved, they prove for it.
    one, another = status["identities"][:2]
    entries = [witnessed["entry"] for witnessed in one["key_history"]]
    id_certificates._verify_key_history(one["id"], entries)
    with pytest.raises(FederationAuthorityError):
        id_certificates._verify_key_history(another["id"], entries)


@pytest.mark.asyncio
async def test_a_server_answers_others_while_it_verifies_a_history(tree, monkeypatch):
    holders, certificates = await _chain(tree, depth=1, rotations=1)
    bundle, subject, answer = await _status(tree, holders, certificates)
    started, answered = asyncio.Event(), threading.Event()
    loop, verify_log = asyncio.get_running_loop(), id_certificates.verify_identity_log

    def held_until_another_is_answered(**log):
        loop.call_soon_threadsafe(started.set)
        assert answered.wait(10), "the verification held the event loop"
        return verify_log(**log)

    monkeypatch.setattr(
        id_certificates, "verify_identity_log", held_until_another_is_answered
    )
    checking = asyncio.create_task(
        check_id_chain(
            bundle, subject=subject, evidence=_evidence(answer.json()), domain=DOMAIN
        )
    )
    await started.wait()
    other = await tree.client.get(f"/v1/did/{holders[0].did_aw}/key")
    answered.set()

    assert other.status_code == 200, other.text
    assert (await checking)["reason"] == "verified"
