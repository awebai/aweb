"""The invitation-scoped mailbox-verification statement a verifier signs for an issuer."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key, stable_id_from_did_key
from awid.id_certificate_request import build_id_certificate_request
from awid.id_certificates import IDCertificateError
from awid.mailbox_verification import (
    build_mailbox_statement,
    mailbox_statement_signing_bytes,
    normalise_mailbox_address,
    verify_mailbox_statement,
)

VERIFIER = "https://verifier.example"
ISSUER = "https://holder.acme.example"
VERIFIED_AT = datetime(2026, 12, 8, 10, 0, 0, tzinfo=UTC)


def key():
    seed = SigningKey.generate()
    did = did_from_public_key(bytes(seed.verify_key))
    return seed, did


def signer_for(seed, did):
    return lambda payload: (did, seed.sign(payload).signature)


async def person_request(
    seed,
    did,
    *,
    invitation_id=None,
    kind="human",
    request_id=None,
    domain="acme.example",
):
    return await build_id_certificate_request(
        request_id=request_id or str(uuid.uuid4()),
        invitation_id=invitation_id or str(uuid.uuid4()),
        id=stable_id_from_did_key(did),
        domain=domain,
        parent={"kind": "namespace", "id": domain},
        kind=kind,
        subject_key=did,
        signer=signer_for(seed, did),
    )


@pytest.fixture
def verifier():
    return key()


@pytest.fixture
def bob():
    return key()


async def statement(
    verifier, request, *, address="bob@example.com", lifetime=timedelta(hours=24)
):
    return await build_mailbox_statement(
        verifier=VERIFIER,
        audience=ISSUER,
        request=request,
        address=address,
        verified_at=VERIFIED_AT,
        expires_at=VERIFIED_AT + lifetime,
        signer=signer_for(*verifier),
    )


def verify(raw, keys, request, **overrides):
    arguments = {
        "verifier": VERIFIER,
        "verifier_key": keys[1],
        "audience": ISSUER,
        "request": request,
        "address": "bob@example.com",
        "now": VERIFIED_AT + timedelta(minutes=5),
        **overrides,
    }
    return verify_mailbox_statement(raw, **arguments)


def refused(code, raw, keys, request, **overrides):
    with pytest.raises(IDCertificateError) as caught:
        verify(raw, keys, request, **overrides)
    assert caught.value.code == code


@pytest.mark.asyncio
async def test_a_statement_binds_the_address_and_audience_to_the_exact_request(
    verifier, bob
):
    request = await person_request(*bob)
    raw = await statement(verifier, request, address="  Bob@Example.com ")
    signed = json.loads(raw)
    asked = json.loads(request)["request"]
    assert set(signed) == {"statement", "signature"}
    assert signed["statement"] == {
        "v": 1,
        "type": "aweb.mailbox-verification",
        "verifier": VERIFIER,
        "audience": ISSUER,
        "invitation_id": asked["invitation_id"],
        "request_id": asked["request_id"],
        "request_sha256": base64.urlsafe_b64encode(hashlib.sha256(request).digest())
        .rstrip(b"=")
        .decode(),
        "subject": {"id": asked["id"], "key": asked["subject_key"]},
        "address": "bob@example.com",
        "verified_at": "2026-12-08T10:00:00Z",
        "expires_at": "2026-12-09T10:00:00Z",
    }
    signature = base64.urlsafe_b64decode(signed["signature"] + "==")
    verifier[0].verify_key.verify(
        mailbox_statement_signing_bytes(signed["statement"]), signature
    )
    assert mailbox_statement_signing_bytes(signed["statement"]).startswith(
        b"aweb.mailbox-verification/1\n"
    )
    assert verify(raw, verifier, request) == signed["statement"]


@pytest.mark.asyncio
async def test_evidence_for_another_request_or_key_is_refused(verifier, bob):
    request = await person_request(*bob)
    raw = await statement(verifier, request)
    asked = json.loads(request)["request"]
    same_invitation_other_key = await person_request(
        *key(), invitation_id=asked["invitation_id"]
    )
    refused("request_binding_mismatch", raw, verifier, same_invitation_other_key)
    same_key_other_request = await person_request(
        *bob, invitation_id=asked["invitation_id"]
    )
    refused("request_binding_mismatch", raw, verifier, same_key_other_request)
    same_ids_other_bytes = await person_request(
        *bob,
        invitation_id=asked["invitation_id"],
        request_id=asked["request_id"],
        domain="other.example",
    )
    refused("request_binding_mismatch", raw, verifier, same_ids_other_bytes)


@pytest.mark.asyncio
async def test_another_address_verifier_or_audience_is_refused(verifier, bob):
    request = await person_request(*bob)
    raw = await statement(verifier, request)
    refused("address_mismatch", raw, verifier, request, address="mallory@example.com")
    refused("invalid_signature", raw, verifier, request, verifier_key=key()[1])
    refused(
        "verifier_mismatch", raw, verifier, request, verifier="https://other.example"
    )
    refused(
        "audience_mismatch",
        raw,
        verifier,
        request,
        audience="https://other-issuer.example",
    )


def resigned(verifier, signed, **times):
    signed = copy.deepcopy(signed)
    signed["statement"].update(times)
    signed["signature"] = (
        base64.urlsafe_b64encode(
            verifier[0]
            .sign(mailbox_statement_signing_bytes(signed["statement"]))
            .signature
        )
        .rstrip(b"=")
        .decode()
    )
    return json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()


@pytest.mark.asyncio
async def test_a_statement_is_valid_only_within_its_window(verifier, bob):
    request = await person_request(*bob)
    raw = await statement(verifier, request, lifetime=timedelta(hours=1))
    refused(
        "statement_expired",
        raw,
        verifier,
        request,
        now=VERIFIED_AT + timedelta(hours=1),
    )
    refused(
        "statement_not_yet_valid",
        raw,
        verifier,
        request,
        now=VERIFIED_AT - timedelta(minutes=10),
    )
    assert verify(raw, verifier, request, now=VERIFIED_AT - timedelta(seconds=30))


@pytest.mark.asyncio
async def test_a_statement_lives_at_most_a_day(verifier, bob):
    request = await person_request(*bob)
    with pytest.raises(IDCertificateError) as caught:
        await statement(verifier, request, lifetime=timedelta(hours=24, seconds=1))
    assert caught.value.code == "invalid_shape"
    signed = json.loads(await statement(verifier, request))
    longer = resigned(verifier, signed, expires_at="2026-12-09T10:00:01Z")
    refused("statement_lifetime_too_long", longer, verifier, request)


@pytest.mark.asyncio
async def test_a_statement_expires_after_it_was_verified(verifier, bob):
    # A pinned verifier's own signed output must meet the same window the
    # builder enforces: expires_at strictly after verified_at.
    request = await person_request(*bob)
    signed = json.loads(await statement(verifier, request))
    for expires_at in ("2026-12-08T10:00:00Z", "2026-12-08T09:59:59Z"):
        refused(
            "statement_window_invalid",
            resigned(verifier, signed, expires_at=expires_at),
            verifier,
            request,
            now=VERIFIED_AT - timedelta(seconds=30),
        )
    shortest = resigned(verifier, signed, expires_at="2026-12-08T10:00:01Z")
    assert verify(shortest, verifier, request, now=VERIFIED_AT)
    assert verify(shortest, verifier, request, now=VERIFIED_AT - timedelta(seconds=59))


@pytest.mark.asyncio
async def test_an_altered_statement_is_refused(verifier, bob):
    request = await person_request(*bob)
    signed = json.loads(await statement(verifier, request))
    signed["statement"]["address"] = "mallory@example.com"
    altered = json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()
    refused(
        "invalid_signature", altered, verifier, request, address="mallory@example.com"
    )
    refused(
        "noncanonical_json",
        json.dumps(json.loads(await statement(verifier, request)), indent=1).encode(),
        verifier,
        request,
    )


@pytest.mark.asyncio
async def test_only_a_valid_human_issue_request_gets_a_statement(verifier, bob):
    agent = await person_request(*bob, kind="agent")
    with pytest.raises(IDCertificateError) as caught:
        await statement(verifier, agent)
    assert caught.value.code == "invalid_shape"
    request = json.loads(await person_request(*bob))
    signature = bytearray(base64.urlsafe_b64decode(request["signature"] + "=="))
    signature[0] ^= 0x01
    request["signature"] = (
        base64.urlsafe_b64encode(bytes(signature)).rstrip(b"=").decode()
    )
    with pytest.raises(IDCertificateError) as caught:
        await statement(
            verifier,
            json.dumps(request, sort_keys=True, separators=(",", ":")).encode(),
        )
    assert caught.value.code == "invalid_signature"
    with pytest.raises(IDCertificateError) as caught:
        await statement(verifier, await person_request(*bob), address="not an address")
    assert caught.value.code == "address_invalid"


@pytest.mark.parametrize(
    "text,normal",
    [
        (" Bob@Example.COM ", "bob@example.com"),
        ("a.b+c@sub.example.org", "a.b+c@sub.example.org"),
    ],
)
def test_addresses_normalise_as_the_verifier_normalises(text, normal):
    assert normalise_mailbox_address(text) == normal


@pytest.mark.parametrize(
    "text", ["", "bob", "bob@localhost", "bob @example.com", "a" * 250 + "@x.example"]
)
def test_text_that_is_not_an_address_is_refused(text):
    with pytest.raises(IDCertificateError) as caught:
        normalise_mailbox_address(text)
    assert caught.value.code == "address_invalid"
