"""ID statements acquired through the holder-authenticated DID mapping read.

docs/awid-sot.md, "Acquiring the statement": the holder of a registered
identity obtains its ID statement from GET /v1/did/{did_aw}/full at that
identity's registry. The statement carries the six member-standing claims
for the exact current registered ID certificate.
"""

import base64
import hashlib
import json
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from awid.did import generate_keypair
from awid.signing import sign_message
from nacl.signing import SigningKey

from id_tree_support import (
    ORIGIN,
    Tree,
    at,
    certificate,
    certificate_id,
    did_aw,
    did_key,
    seed,
)

_OBSERVED = at("2026-10-26T00:10:00Z")


@pytest.fixture
def registry_key(monkeypatch, tmp_path):
    key_seed, _ = generate_keypair()
    key_file = tmp_path / "registry-key.pem"
    key_file.write_bytes(
        b"-----BEGIN ED25519 PRIVATE KEY-----\n"
        + base64.b64encode(key_seed)
        + b"\n-----END ED25519 PRIVATE KEY-----\n"
    )
    monkeypatch.setenv("AWID_STANDING_SIGNING_KEY_FILE", str(key_file))
    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", ORIGIN)
    return SigningKey(key_seed)


@pytest_asyncio.fixture
async def tree(registry_key, clocked_client, manual_clock):
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    for key_name in ("alice", "bob"):
        await tree.did(key_name)
    await tree.enroll("alice", when=at("2026-10-26T00:01:00Z"))
    await tree.enroll("alice", "bob", when=at("2026-10-26T00:02:00Z"))
    tree.clock.now = _OBSERVED
    return tree


def _canonical(value) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()


def _base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


async def _full(tree, key_name: str, *, signer: str | None = None):
    path = f"/v1/did/{did_aw(key_name)}/full"
    signer = signer or key_name
    timestamp = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    signature = sign_message(seed(signer), f"{timestamp}\nGET\n{path}".encode())
    return await tree.client.get(
        path,
        headers={
            "Authorization": f"DIDKey {did_key(signer)} {signature}",
            "X-AWEB-Timestamp": timestamp,
        },
    )


async def _handle(awid_db_infra, key_name: str) -> bytes:
    return await awid_db_infra.get_manager().fetch_value(
        "SELECT standing_handle FROM {{tables.id_certificates}} "
        "WHERE id = $1 AND superseded_at IS NULL",
        did_aw(key_name),
    )


def _verified_claims(response, registry_key) -> dict:
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    claims = dict(response.json()["standing"])
    encoded = claims.pop("signature")
    signature = base64.urlsafe_b64decode(encoded + "==")
    assert len(signature) == 64 and encoded == _base64url(signature)
    registry_key.verify_key.verify(
        b"aweb.member-standing/1\n" + _canonical(claims), signature
    )
    return claims


@pytest.mark.asyncio
async def test_the_holder_acquires_its_id_statement(tree, registry_key, awid_db_infra):
    handle = await _handle(awid_db_infra, "bob")
    assert handle is not None and len(handle) == 16

    claims = _verified_claims(await _full(tree, "bob"), registry_key)

    assert claims == {
        "certificate_sha256": hashlib.sha256(
            _canonical(certificate("bob"))
        ).hexdigest(),
        "member_did_key": did_key("bob"),
        "issuer": ORIGIN,
        "cut": "0",
        "handle": _base64url(handle),
        "expires_at": "2026-10-26T00:40:00Z",
    }
    # The digest is of the complete signed certificate, not its ID.
    assert certificate_id("bob") != "sha256:" + claims["certificate_sha256"]


@pytest.mark.asyncio
async def test_renewal_of_an_unchanged_binding_keeps_its_handle(
    tree, registry_key, awid_db_infra
):
    first = _verified_claims(await _full(tree, "bob"), registry_key)
    tree.clock.now = at("2026-10-26T00:20:00Z")
    second = _verified_claims(await _full(tree, "bob"), registry_key)

    assert second["handle"] == first["handle"]
    assert second["expires_at"] == "2026-10-26T00:50:00Z"
    assert await _handle(awid_db_infra, "alice") != await _handle(awid_db_infra, "bob")


@pytest.mark.asyncio
async def test_another_key_cannot_read_the_mapping_or_its_statement(tree):
    response = await _full(tree, "bob", signer="alice")
    assert response.status_code == 403, response.text
    assert "standing" not in response.text


@pytest.mark.asyncio
async def test_a_revoked_identity_gets_no_statement(tree):
    revoked = await tree.revoke(
        "bob", "bob", expected_head=certificate_id("bob"), when=_OBSERVED
    )
    assert revoked.status_code == 200, revoked.text

    response = await _full(tree, "bob")

    assert response.status_code == 200, response.text
    assert "standing" not in response.json()
    assert "no-store" not in response.headers.get("cache-control", "")


@pytest.mark.asyncio
async def test_an_ended_handle_is_not_renewed(tree, awid_db_infra):
    await awid_db_infra.get_manager().execute(
        "UPDATE {{tables.id_certificates}} SET standing_handle_ended = TRUE "
        "WHERE id = $1 AND superseded_at IS NULL",
        did_aw("bob"),
    )

    response = await _full(tree, "bob")

    assert response.status_code == 200, response.text
    assert "standing" not in response.json()


@pytest.mark.asyncio
async def test_an_unenrolled_identity_gets_its_mapping_without_a_statement(tree):
    await tree.did("other_human")

    response = await _full(tree, "other_human")

    assert response.status_code == 200, response.text
    assert set(response.json()) == {
        "did_aw",
        "current_did_key",
        "created_at",
        "updated_at",
    }
