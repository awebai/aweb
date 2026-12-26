"""Member statements acquired through the existing signed certificate fetch."""

import asyncio
import base64
import hashlib
import json
from datetime import timedelta

import pytest

from conftest import controller_keypair, send_controller_request
from rotation_race_harness import blocked_backend
from test_team_server_rotation import BASE, register_certificate
from test_controller_request_v2_http import certificate_body
from test_namespaces import _register_certificate, _revoke_certificate
from test_standing_feed_migration import leave_pre_feed_certificate_handle_unset
from test_standing_feed_ranges import _ISSUER, _OBSERVATION
from test_standing_feed_ranges import feed_signing_config as feed_signing_config
from test_standing_feed_transactions import (
    _APPEND_LOCK,
    _install_append_pause,
    _revoke,
    _standing_handle,
)
from test_team_recreation_revocations import _create_team_with_key, _delete_team


async def _register(env, cert):
    registered = await send_controller_request(
        env,
        "POST",
        f"{BASE}/certificates",
        {
            "domain": "local",
            "operation": "register_certificate",
            "team_name": "base",
            "certificate_id": cert["certificate_id"],
        },
        cert,
        signer=env.team,
    )
    assert registered.status_code == 200, registered.text


async def _registered_member(env, *, alias="member"):
    member = controller_keypair()
    cert = certificate_body(env, member=member, alias=alias)
    await _register(env, cert)
    return cert, member


async def _fetch(env, cert, signer):
    return await send_controller_request(
        env,
        "GET",
        f"{BASE}/certificates/{cert['certificate_id']}",
        {"domain": "local", "operation": "read_team", "name": "base"},
        signer=signer,
    )


async def _rotate(env, expected, key):
    """Rotate the team key from ``expected``, the current key the route requires, to ``key``."""
    result = await send_controller_request(
        env,
        "POST",
        f"{BASE}/rotate",
        {
            "domain": "local",
            "operation": "rotate_team_key",
            "name": "base",
            "expected_team_did_key": expected,
            "new_team_did_key": key,
        },
        {"expected_team_did_key": expected, "new_team_did_key": key},
    )
    assert result.status_code == 200, result.text


def _canonical(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()


def _base64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _assert_statement(response, cert, key, handle, *, cut):
    assert response.status_code == 200, response.text
    assert "standing" in response.json(), response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["certificate"] == cert["certificate"]
    statement = response.json()["standing"]
    claims = dict(statement)
    encoded_signature = claims.pop("signature")
    signature = base64.urlsafe_b64decode(encoded_signature + "==")
    assert len(signature) == 64 and encoded_signature == _base64url(signature)
    key.verify_key.verify(b"aweb.member-standing/1\n" + _canonical(claims), signature)
    assert claims == {
        "certificate_sha256": hashlib.sha256(
            _canonical(json.loads(base64.b64decode(cert["certificate"])))
        ).hexdigest(),
        "member_did_key": cert["member_did_key"],
        "issuer": _ISSUER,
        "cut": cut,
        "handle": _base64url(handle),
        "expires_at": "2026-11-29T10:45:00Z",
    }


@pytest.mark.asyncio
async def test_only_exact_holder_acquires_statement(
    feed_signing_config, controller_app
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    cert, member = await _registered_member(env)
    other = await register_certificate(env)
    assert (await _revoke(env, other["certificate_id"])).status_code == 200
    path = f"{BASE}/certificates/{cert['certificate_id']}"

    assert (await env.client.get(path)).status_code == 401
    for other_signer in (env.team, controller_keypair()):
        assert (await _fetch(env, cert, other_signer)).status_code == 403
    status = await env.client.get(f"{path}/status")
    assert status.status_code == 200, status.text
    assert set(status.json()) == {
        "team_id",
        "team_did_key",
        "status",
        "revoked_at",
        "replaced_by",
        "not_trusted_since",
        "said_at",
    }

    handle = await _standing_handle(env.db, cert["certificate_id"])
    readings = iter([_OBSERVATION, _OBSERVATION + timedelta(seconds=5)])
    env.app.state.id_tree_clock = lambda: next(readings)
    _assert_statement(
        await _fetch(env, cert, member), cert, feed_signing_config, handle, cut="1"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("real_change", [True, False], ids=["key-return", "same-key"])
async def test_ended_handle_cannot_be_renewed(
    feed_signing_config, controller_app, real_change
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    cert, member = await _registered_member(env)
    original = env.team[1]
    if real_change:
        rotated = controller_keypair()[1]
        await _rotate(env, original, rotated)
        await _rotate(env, rotated, original)
    else:
        await _rotate(env, original, original)

    response = await _fetch(env, cert, member)
    if real_change:
        assert response.status_code == 200, response.text
        assert response.json()["revoked_at"] is None
        assert response.json()["certificate"] == cert["certificate"]
        assert "standing" not in response.json()
    else:
        handle = await _standing_handle(env.db, cert["certificate_id"])
        _assert_statement(response, cert, feed_signing_config, handle, cut="0")


@pytest.mark.asyncio
async def test_historical_revocation_survives_team_recreation(
    feed_signing_config, controller_app
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    cert, member = await _registered_member(env)
    cert_id = cert["certificate_id"]
    path = f"{BASE}/certificates/{cert_id}"
    assert (await _revoke(env, cert_id)).status_code == 200
    before = await env.client.get(f"{path}/status")
    assert before.status_code == 200, before.text
    assert before.json()["status"] == "revoked"

    ns_key, ns_did = env.controller
    await _delete_team(env.client, ns_key, ns_did, "local", "base")
    await _create_team_with_key(
        env.client, ns_key, ns_did, "local", "base", env.team[1]
    )
    await _register(env, cert)
    fresh, fresh_member = await _registered_member(env, alias="new-member")

    status = await env.client.get(f"{path}/status")
    assert status.status_code == 200, status.text
    assert status.json() == before.json()
    retained = await _fetch(env, cert, member)
    assert retained.status_code == 200, retained.text
    assert retained.json()["revoked_at"] is None
    assert retained.json()["certificate"] == cert["certificate"]

    fresh_status = await env.client.get(
        f"{BASE}/certificates/{fresh['certificate_id']}/status"
    )
    assert fresh_status.status_code == 200, fresh_status.text
    assert fresh_status.json()["status"] == "active"
    handle = await _standing_handle(env.db, fresh["certificate_id"])
    _assert_statement(
        await _fetch(env, fresh, fresh_member),
        fresh,
        feed_signing_config,
        handle,
        cut="1",
    )
    assert "standing" not in retained.json()


@pytest.mark.asyncio
async def test_another_teams_revocation_does_not_end_standing(
    feed_signing_config, controller_app
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    cert, member = await _registered_member(env)
    cert_id = cert["certificate_id"]
    handle = await _standing_handle(env.db, cert_id)
    ns_key, ns_did = env.controller
    team_key, team_did = env.team
    await _create_team_with_key(env.client, ns_key, ns_did, "local", "peer", team_did)
    await _register_certificate(
        env.client, team_key, team_did, "local", "peer", cert_id
    )
    await _revoke_certificate(env.client, team_key, team_did, "local", "peer", cert_id)
    peer = await env.client.get(
        f"/v1/namespaces/local/teams/peer/certificates/{cert_id}/status"
    )
    assert peer.status_code == 200, peer.text
    assert peer.json()["status"] == "revoked"

    base = await env.client.get(f"{BASE}/certificates/{cert_id}/status")
    assert base.status_code == 200, base.text
    assert base.json()["status"] == "active"
    _assert_statement(
        await _fetch(env, cert, member), cert, feed_signing_config, handle, cut="1"
    )


@pytest.mark.asyncio
async def test_precommit_statement_keeps_its_visible_cut(
    feed_signing_config, controller_app
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    cert, member = await _registered_member(env)
    cert_id = cert["certificate_id"]
    handle = await _standing_handle(env.db, cert_id)
    await _install_append_pause(env.db, first_id=cert_id, abort_first=False)

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            await gate.fetch_value(
                "SELECT pg_advisory_xact_lock($1::bigint)", _APPEND_LOCK
            )
            pid = await gate.fetch_value("SELECT pg_backend_pid()")
            revoke = tasks.create_task(_revoke(env, cert_id))
            await blocked_backend(env.db, blocked_by=pid, request=revoke)
            async with asyncio.timeout(5):
                before = await _fetch(env, cert, member)

    assert revoke.result().status_code == 200
    after = await _fetch(env, cert, member)
    assert after.status_code == 409, after.text
    assert "standing" not in after.json()
    _assert_statement(before, cert, feed_signing_config, handle, cut="0")


@pytest.mark.asyncio
@pytest.mark.parametrize("unavailable", ["signer", "handle", "deadline"])
async def test_unavailable_standing_keeps_successful_certificate_fetch(
    feed_signing_config, controller_app, unavailable
):
    env = controller_app
    env.app.state.id_tree_clock = lambda: _OBSERVATION
    cert, member = await _registered_member(env)
    if unavailable == "signer":
        env.app.state.standing_signer = None
    elif unavailable == "handle":
        await leave_pre_feed_certificate_handle_unset(env.db, cert["certificate_id"])
    else:
        deadline = _OBSERVATION.replace(microsecond=0) + timedelta(minutes=30)
        readings = iter([_OBSERVATION, deadline])
        env.app.state.id_tree_clock = lambda: next(readings)

    response = await _fetch(env, cert, member)
    assert response.status_code == 200, response.text
    assert response.json()["certificate"] == cert["certificate"]
    assert "standing" not in response.json()
    if unavailable == "handle":
        assert (
            await env.db.fetch_value(
                "SELECT standing_handle IS NULL FROM {{tables.team_certificates}} "
                "WHERE certificate_id = $1",
                cert["certificate_id"],
            )
            is True
        )
