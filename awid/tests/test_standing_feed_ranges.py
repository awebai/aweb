"""Signed range conformance against committed PostgreSQL credential changes."""

import asyncio
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from nacl.signing import SigningKey, VerifyKey

from awid.did import generate_keypair, public_key_from_did
from awid.signing import canonical_json_bytes
from awid_service import standing_feed
from conftest import controller_keypair, send_controller_request
from rotation_race_harness import _blocked_backend
from test_attestation_record_routes import register_certificate
from test_standing_feed_transactions import (
    _APPEND_LOCK,
    _install_append_pause,
    _revoke,
    _standing_handle,
)


_ISSUER = "https://registry.example"
_OBSERVATION = datetime(2026, 11, 29, 10, 15, 0, 999999, tzinfo=timezone.utc)


def _encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _claims(range_response, public_key):
    claims = dict(range_response)
    signature = claims.pop("signature")
    raw = base64.urlsafe_b64decode(signature + "==")
    assert len(raw) == 64 and signature == _encoded(raw)
    body = json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    VerifyKey(public_key).verify(b"aweb.revocation-feed/1\n" + body.encode(), raw)
    return claims


@pytest.mark.asyncio
async def test_signed_range_pages_and_empty_idle_use_one_wire_shape(controller_app):
    env = controller_app
    seed, public = generate_keypair()
    first = (await register_certificate(env))["certificate_id"]
    second = (await register_certificate(env))["certificate_id"]
    first_handle = _encoded(await _standing_handle(env.db, first))
    second_handle = _encoded(await _standing_handle(env.db, second))
    assert (await _revoke(env, first)).status_code == 200
    assert (await _revoke(env, second)).status_code == 200

    async def read(after, observed=_OBSERVATION):
        return await standing_feed.read_signed_range(
            env.db,
            issuer=_ISSUER,
            signing_key=seed,
            after=after,
            limit=1,
            clock=lambda: observed,
        )

    partial = _claims(await read(0), public)
    assert partial == {
        "issuer": _ISSUER,
        "after": "0",
        "cut": "1",
        "handles": [first_handle],
        "observed_at": None,
    }
    tail = _claims(await read(1), public)
    assert tail == {
        "issuer": _ISSUER,
        "after": "1",
        "cut": "2",
        "handles": [second_handle],
        "observed_at": "2026-11-29T10:15:00Z",
    }
    idle = _claims(await read(2, _OBSERVATION + timedelta(seconds=3)), public)
    assert idle == {
        "issuer": _ISSUER,
        "after": "2",
        "cut": "2",
        "handles": [],
        "observed_at": "2026-11-29T10:15:03Z",
    }
    with pytest.raises(ValueError, match="after"):
        await read(3)


@pytest.mark.asyncio
async def test_signed_head_stays_at_the_visible_prefix_while_append_is_held(
    controller_app,
):
    env = controller_app
    seed, public = generate_keypair()
    certificate = (await register_certificate(env))["certificate_id"]
    handle = _encoded(await _standing_handle(env.db, certificate))
    await _install_append_pause(env.db, first_id=certificate, abort_first=False)

    async def read():
        return await standing_feed.read_signed_range(
            env.db,
            issuer=_ISSUER,
            signing_key=seed,
            after=0,
            limit=1,
            clock=lambda: _OBSERVATION,
        )

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            await gate.fetch_value(
                "SELECT pg_advisory_xact_lock($1::bigint)", _APPEND_LOCK
            )
            gate_pid = await gate.fetch_value("SELECT pg_backend_pid()")
            revoke = tasks.create_task(_revoke(env, certificate))
            await _blocked_backend(env.db, blocked_by=gate_pid, request=revoke)
            # A reader can finish while the actual writer holds the head.
            async with asyncio.timeout(5):
                held = _claims(await read(), public)
            assert held == {
                "issuer": _ISSUER,
                "after": "0",
                "cut": "0",
                "handles": [],
                "observed_at": "2026-11-29T10:15:00Z",
            }

    assert revoke.result().status_code == 200
    committed = _claims(await read(), public)
    assert committed == {
        "issuer": _ISSUER,
        "after": "0",
        "cut": "1",
        "handles": [handle],
        "observed_at": "2026-11-29T10:15:00Z",
    }


@pytest.fixture
def feed_signing_config(monkeypatch, tmp_path):
    seed, _ = generate_keypair()
    key_file = tmp_path / "registry-key.pem"
    key_file.write_bytes(
        b"-----BEGIN ED25519 PRIVATE KEY-----\n"
        + base64.b64encode(seed)
        + b"\n-----END ED25519 PRIVATE KEY-----\n"
    )
    monkeypatch.setenv("AWID_STANDING_SIGNING_KEY_FILE", str(key_file))
    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", _ISSUER)
    return SigningKey(seed)


@pytest.mark.asyncio
async def test_public_feed_uses_the_configured_registry_key(
    feed_signing_config, controller_app
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    key = await env.client.get("/v1/registry/signing-key")
    assert key.status_code == 200, key.text
    assert key.headers["cache-control"] == "no-store"
    assert set(key.json()) == {"did_key"}
    public = public_key_from_did(key.json()["did_key"])
    assert public == bytes(feed_signing_config.verify_key)

    certificate = (await register_certificate(env))["certificate_id"]
    handle = _encoded(await _standing_handle(env.db, certificate))
    assert (await _revoke(env, certificate)).status_code == 200
    page = await env.client.get(
        "/v1/revocation-feed", headers={"Host": "wrong.example"}
    )
    assert page.status_code == 200, page.text
    assert page.headers["cache-control"] == "no-store"
    assert _claims(page.json(), public) == {
        "issuer": _ISSUER,
        "after": "0",
        "cut": "1",
        "handles": [handle],
        "observed_at": "2026-11-29T10:15:00Z",
    }

    env.app.state.id_tree_clock = lambda: _OBSERVATION + timedelta(seconds=4)
    idle = await env.client.get("/v1/revocation-feed", params={"after": "1"})
    assert idle.status_code == 200, idle.text
    assert _claims(idle.json(), public) == {
        "issuer": _ISSUER,
        "after": "1",
        "cut": "1",
        "handles": [],
        "observed_at": "2026-11-29T10:15:04Z",
    }
    for after in ("01", "-1", "9223372036854775808", "2"):
        refused = await env.client.get("/v1/revocation-feed", params={"after": after})
        assert refused.status_code == 422, refused.text


@pytest.mark.asyncio
async def test_public_feed_bounds_each_range_and_withholds_partial_freshness(
    feed_signing_config, controller_app
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    handles = [standing_feed.new_handle() for _ in range(201)]
    # Seed a committed feed using its actual transactional batch writer.
    async with env.db.transaction() as tx:
        await standing_feed.append_invalidations(tx, handles)
    public = bytes(feed_signing_config.verify_key)

    first = await env.client.get("/v1/revocation-feed")
    assert first.status_code == 200, first.text
    assert _claims(first.json(), public) == {
        "issuer": _ISSUER,
        "after": "0",
        "cut": "200",
        "handles": [_encoded(handle) for handle in handles[:200]],
        "observed_at": None,
    }
    tail = await env.client.get("/v1/revocation-feed", params={"after": "200"})
    assert tail.status_code == 200, tail.text
    assert _claims(tail.json(), public) == {
        "issuer": _ISSUER,
        "after": "200",
        "cut": "201",
        "handles": [_encoded(handles[200])],
        "observed_at": "2026-11-29T10:15:00Z",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("real_change", [True, False], ids=["rekey", "same-key"])
async def test_signed_feed_covers_unreplaced_old_key_statement(
    feed_signing_config, controller_app, real_change
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    certificate = await register_certificate(env)
    certificate_id = certificate["certificate_id"]
    handle = _encoded(await _standing_handle(env.db, certificate_id))
    blob = base64.urlsafe_b64decode(certificate["certificate"] + "===")
    # A real registry-signed fixture of the issued statement. Statement
    # issuance is exercised separately by its owning slice.
    claims = {
        "issuer": _ISSUER,
        "certificate_sha256": hashlib.sha256(
            canonical_json_bytes(json.loads(blob))
        ).hexdigest(),
        "member_did_key": certificate["member_did_key"],
        "cut": "0",
        "handle": handle,
        "expires_at": "2026-11-29T10:45:00Z",
    }
    plain = b"aweb.member-standing/1\n" + canonical_json_bytes(claims)
    signature = feed_signing_config.sign(plain).signature
    feed_signing_config.verify_key.verify(plain, signature)

    async def rotate(expected_key, key):
        return await send_controller_request(
            env,
            "POST",
            "/v1/namespaces/local/teams/base/rotate",
            {
                "domain": "local",
                "operation": "rotate_team_key",
                "name": "base",
                "expected_team_did_key": expected_key,
                "new_team_did_key": key,
            },
            {"expected_team_did_key": expected_key, "new_team_did_key": key},
        )

    new_key = controller_keypair()[1] if real_change else env.team[1]
    response = await rotate(env.team[1], new_key)
    assert response.status_code == 200, response.text
    assert response.json()["key_changed"] is real_change
    page = await env.client.get("/v1/revocation-feed", params={"after": claims["cut"]})
    assert page.status_code == 200, page.text
    observed = _claims(page.json(), bytes(feed_signing_config.verify_key))
    assert observed["handles"] == ([claims["handle"]] if real_change else [])
    if real_change:
        assert (await rotate(new_key, env.team[1])).status_code == 200
        row = await env.db.fetch_one(
            """
            SELECT revoked_at, standing_handle, standing_handle_ended
            FROM {{tables.team_certificates}} WHERE certificate_id = $1
            """,
            certificate_id,
        )
        assert row["standing_handle_ended"] is True
        assert _encoded(row["standing_handle"]) == handle
        assert row["revoked_at"] is None
        assert (await _revoke(env, certificate_id)).status_code == 200
        idle = await env.client.get("/v1/revocation-feed", params={"after": "1"})
        assert idle.status_code == 200, idle.text
        assert (
            _claims(idle.json(), bytes(feed_signing_config.verify_key))["handles"] == []
        )


@pytest.fixture
def no_feed_signing_key(monkeypatch):
    monkeypatch.delenv("AWID_STANDING_SIGNING_KEY_FILE", raising=False)


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_feed_signing_key")
async def test_public_feed_without_configured_authority_is_unavailable(controller_app):
    for path in ("/v1/revocation-feed", "/v1/registry/signing-key"):
        response = await controller_app.client.get(path)
        assert response.status_code == 503, response.text
        assert response.json() == {"detail": "Standing feed unavailable"}
