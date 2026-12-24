"""Every DID-log entry the registry stores is one the strict verifier accepts.

The log is append-only: an entry the verifier refuses makes that identity, and
every ID certificate chain through it, unverifiable for good.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.identity_log_verify import verify_identity_log
from awid.signature_wire import decode_base64
from identity_support import request_registration, request_rotation


def _keypair():
    signing_key, public_key = generate_keypair()
    return signing_key, did_from_public_key(public_key)


def _seconds() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _microseconds() -> str:
    return _seconds().replace("Z", ".123456Z")


def _padded(signature: str) -> str:
    return base64.b64encode(decode_base64(signature)).decode()


def _url_safe(signature: str) -> str:
    # Not every signature has a digit the two alphabets spell differently.
    return "-" + signature[1:]


def _with_an_offset() -> str:
    return datetime.now(timezone(timedelta(hours=2))).isoformat(timespec="seconds")


@pytest.mark.parametrize(
    "options",
    [
        {"timestamp": _microseconds},
        {"timestamp": lambda: f" {_seconds()} "},
        {"timestamp": lambda: _seconds().removesuffix("Z")},
        {"timestamp": lambda: f"{_seconds()[:11]}24:00:00Z"},
        {"encode_proof": _padded},
        {"encode_proof": _url_safe},
    ],
    ids=["microseconds", "whitespace", "no-zone", "hour-24", "padded", "url-safe"],
)
@pytest.mark.asyncio
async def test_a_registration_outside_the_log_grammar_stores_nothing(client, options):
    signing_key, did_key = _keypair()
    if "timestamp" in options:
        options = {"timestamp": options["timestamp"]()}

    refused = await request_registration(client, signing_key, did_key, **options)

    assert refused.status_code == 422, refused.text
    did_aw = stable_id_from_did_key(did_key)
    assert (await client.get(f"/v1/did/{did_aw}/key")).status_code == 404


@pytest.mark.parametrize("timestamp", [_seconds, _with_an_offset])
@pytest.mark.asyncio
async def test_a_stored_log_verifies(client, timestamp):
    signing_key, did_key = _keypair()
    registered = await request_registration(
        client, signing_key, did_key, timestamp=timestamp()
    )
    assert registered.status_code == 200, registered.text
    did_aw = registered.json()["did_aw"]
    _, new_did_key = _keypair()
    rotated = await request_rotation(
        client, signing_key, did_aw, did_key, new_did_key, timestamp=timestamp()
    )
    assert rotated.status_code == 200, rotated.text

    log = await client.get(f"/v1/did/{did_aw}/log")
    verify_identity_log(
        did_aw=did_aw, entries=log.json(), expected_current_did_key=new_did_key
    )


@pytest.mark.asyncio
async def test_a_rotation_outside_the_log_grammar_changes_nothing(client):
    signing_key, did_key = _keypair()
    registered = await request_registration(client, signing_key, did_key)
    assert registered.status_code == 200, registered.text
    did_aw = registered.json()["did_aw"]
    _, new_did_key = _keypair()

    refused = await request_rotation(
        client, signing_key, did_aw, did_key, new_did_key, timestamp=_microseconds()
    )

    assert refused.status_code == 422, refused.text
    current = await client.get(f"/v1/did/{did_aw}/key")
    assert current.json()["current_did_key"] == did_key
    assert current.json()["log_head"]["seq"] == 1
