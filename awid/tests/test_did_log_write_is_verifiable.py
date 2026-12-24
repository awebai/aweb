"""Every DID-log entry the registry stores is one the strict verifier accepts.

The log is append-only: an entry the verifier refuses makes that identity, and
every ID certificate chain through it, unverifiable for good.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone

import pytest

from awid.did import did_from_public_key, generate_keypair
from awid.identity_log_verify import verify_identity_log
from awid.signature_wire import decode_base64
from identity_support import request_registration, request_rotation


def _keypair():
    signing_key, public_key = generate_keypair()
    return signing_key, did_from_public_key(public_key)


def _microseconds() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=123456)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _padded(signature: str) -> str:
    return base64.b64encode(decode_base64(signature)).decode()


def _url_safe(signature: str) -> str:
    return base64.urlsafe_b64encode(decode_base64(signature)).decode().rstrip("=")


async def _stored_log_verifies(client, did_aw: str, current_did_key: str) -> None:
    log = await client.get(f"/v1/did/{did_aw}/log")
    assert log.status_code == 200, log.text
    verify_identity_log(
        did_aw=did_aw, entries=log.json(), expected_current_did_key=current_did_key
    )


@pytest.mark.parametrize(
    "variant",
    [
        {"timestamp": "microseconds"},
        {"timestamp": "surrounding whitespace"},
        {"encode_proof": _padded},
        {"encode_proof": _url_safe},
    ],
    ids=["microseconds", "whitespace", "padded-signature", "url-safe-signature"],
)
@pytest.mark.asyncio
async def test_a_registration_is_refused_or_its_entry_verifies(client, variant):
    signing_key, did_key = _keypair()
    options = dict(variant)
    if options.get("timestamp") == "microseconds":
        options["timestamp"] = _microseconds()
    elif options.get("timestamp"):
        options["timestamp"] = (
            " " + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + " "
        )
    # A URL-safe encoding differs only for signatures with a 62 or 63 digit.
    for _ in range(8):
        registered = await request_registration(client, signing_key, did_key, **options)
        if registered.status_code != 200:
            assert registered.status_code == 422, registered.text
            return
        await _stored_log_verifies(client, registered.json()["did_aw"], did_key)
        signing_key, did_key = _keypair()


@pytest.mark.asyncio
async def test_a_rotation_is_refused_or_its_entry_verifies(client):
    signing_key, did_key = _keypair()
    registered = await request_registration(client, signing_key, did_key)
    assert registered.status_code == 200, registered.text
    did_aw = registered.json()["did_aw"]
    _, new_did_key = _keypair()

    rotated = await request_rotation(
        client, signing_key, did_aw, did_key, new_did_key, timestamp=_microseconds()
    )

    if rotated.status_code == 200:
        await _stored_log_verifies(client, did_aw, new_did_key)
    else:
        assert rotated.status_code == 422, rotated.text
        await _stored_log_verifies(client, did_aw, did_key)


@pytest.mark.asyncio
async def test_concurrent_registrations_of_one_identity_answer_without_a_500(client):
    signing_key, did_key = _keypair()
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    answers = await asyncio.gather(
        *(
            request_registration(client, signing_key, did_key, timestamp=timestamp)
            for _ in range(8)
        ),
        return_exceptions=True,
    )

    assert [a for a in answers if isinstance(a, BaseException)] == []
    assert {a.status_code for a in answers} <= {200, 409}
    assert 200 in {a.status_code for a in answers}
