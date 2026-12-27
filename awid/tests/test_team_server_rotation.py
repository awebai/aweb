"""Team-key rotation and the team-server record, the one record a team key signs.

docs/awid-sot.md, "Team-key rotation and the team-server record". Real routes,
PostgreSQL and Redis.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from awid.signing import sign_message
from awid.team_server_record import record_signing_bytes
from test_controller_request_v2_http import certificate_body, keypair, send

TEAM_ID = "base:local"
BASE = "/v1/namespaces/local/teams/base"


def _now(offset_seconds: int = 0) -> str:
    moment = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(
        seconds=offset_seconds
    )
    return moment.isoformat().replace("+00:00", "Z")


async def register_certificate(env):
    body = certificate_body(env, alias=f"m{uuid4().hex[:8]}")
    claims = {
        "domain": "local",
        "operation": "register_certificate",
        "team_name": "base",
        "certificate_id": body["certificate_id"],
    }
    response = await send(
        env, "POST", f"{BASE}/certificates", claims, body, signer=env.team
    )
    assert response.status_code == 200, response.text
    return body


async def _team_key(env):
    return await env.db.fetch_value(
        "SELECT team_did_key FROM {{tables.teams}} WHERE name = 'base'"
    )


async def _rotate(env, new_did, resigned=None, **extra):
    keys = {
        "expected_team_did_key": await _team_key(env),
        "new_team_did_key": new_did,
    }
    body = {**keys, **extra}
    if resigned is not None:
        body["resigned_records"] = resigned
    claims = {
        "domain": "local",
        "operation": "rotate_team_key",
        "name": "base",
        **keys,
    }
    return await send(env, "POST", f"{BASE}/rotate", claims, body)


def _team_server(key_pair, *, issued_at, server_url="https://coord.example/api"):
    record = {
        "v": 1,
        "type": "aweb.team-server",
        "team_id": TEAM_ID,
        "team_did_key": key_pair[1],
        "server_url": server_url,
        "issued_at": issued_at,
    }
    return {
        "record": record,
        "signature": sign_message(key_pair[0], record_signing_bytes(record)),
    }


async def _publish_team_server(env, signed):
    response = await env.client.put(f"{BASE}/server", json=signed)
    assert response.status_code == 200, response.text


@pytest.mark.asyncio
async def test_rotation_swaps_the_key_and_the_team_server_record_together(
    controller_app,
):
    env = controller_app
    await _publish_team_server(env, _team_server(env.team, issued_at=_now(-30)))
    new = keypair()
    resigned = {"team_server": _team_server(new, issued_at=_now())}
    response = await _rotate(env, new[1], resigned)
    assert response.status_code == 200, response.text
    assert await _team_key(env) == new[1]
    assert (await env.client.get(f"{BASE}/server")).json() == resigned["team_server"]


@pytest.mark.asyncio
async def test_a_rotation_without_resigned_records_leaves_the_old_key_record(
    controller_app,
):
    env = controller_app
    stored = _team_server(env.team, issued_at=_now(-30))
    await _publish_team_server(env, stored)
    new = keypair()
    response = await _rotate(env, new[1])
    assert response.status_code == 200, response.text
    assert await _team_key(env) == new[1]
    kept = await env.db.fetch_value(
        "SELECT team_did_key FROM {{tables.team_server_records}}"
    )
    assert kept == env.team[1]


@pytest.mark.asyncio
async def test_a_stored_team_server_record_must_be_re_signed_unchanged(controller_app):
    env = controller_app
    await _publish_team_server(env, _team_server(env.team, issued_at=_now(-30)))
    new = keypair()
    missing = await _rotate(env, new[1], {})
    assert missing.status_code == 409, missing.text
    assert missing.json()["detail"]["code"] == "resigned_records_incomplete"
    assert missing.json()["detail"]["missing"]["team_server"] is True
    moved = _team_server(
        new, issued_at=_now(), server_url="https://elsewhere.example/api"
    )
    changed = await _rotate(env, new[1], {"team_server": moved})
    assert changed.status_code == 409, changed.text
    assert changed.json()["detail"]["changed"]["team_server"] is True
    assert await _team_key(env) == env.team[1]


@pytest.mark.asyncio
async def test_a_re_signed_team_server_record_must_be_newer_than_the_stored_one(
    controller_app,
):
    env = controller_app
    issued_at = _now(-30)
    await _publish_team_server(env, _team_server(env.team, issued_at=issued_at))
    new = keypair()
    same_time = await _rotate(
        env, new[1], {"team_server": _team_server(new, issued_at=issued_at)}
    )
    assert same_time.status_code == 409, same_time.text
    assert same_time.json()["detail"]["changed"]["team_server"] is True
    assert await _team_key(env) == env.team[1]


@pytest.mark.asyncio
async def test_a_team_server_record_signed_with_the_old_key_is_refused(controller_app):
    env = controller_app
    await _publish_team_server(env, _team_server(env.team, issued_at=_now(-30)))
    new = keypair()
    old_key = await _rotate(
        env, new[1], {"team_server": _team_server(env.team, issued_at=_now())}
    )
    assert old_key.status_code == 422, old_key.text
    assert old_key.json()["detail"]["message"].startswith("team_server: ")
    assert await _team_key(env) == env.team[1]


@pytest.mark.asyncio
async def test_a_team_server_record_without_a_stored_one_is_extra(controller_app):
    env = controller_app
    new = keypair()
    extra = await _rotate(
        env, new[1], {"team_server": _team_server(new, issued_at=_now())}
    )
    assert extra.status_code == 409, extra.text
    assert extra.json()["detail"]["extra"]["team_server"] is True
    assert await _team_key(env) == env.team[1]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["team_custodians", "member_custody", "member_person"])
async def test_the_deleted_record_kinds_are_not_part_of_a_rotation(
    controller_app, kind
):
    env = controller_app
    new = keypair()
    response = await _rotate(env, new[1], {kind: []})
    assert response.status_code == 422, response.text
    assert await _team_key(env) == env.team[1]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "custodians/custodian.example",
        "certificates/00000000-0000-4000-8000-000000000001/custody",
        "certificates/00000000-0000-4000-8000-000000000001/person",
        "signed-records",
    ],
)
async def test_the_deleted_record_routes_are_gone(controller_app, path):
    env = controller_app
    assert (await env.client.get(f"{BASE}/{path}")).status_code == 404
    put = await env.client.put(f"{BASE}/{path}", json={})
    assert put.status_code in (404, 405)


@pytest.mark.asyncio
async def test_an_oversize_rotation_is_413(controller_app):
    env = controller_app
    env.app.state.rotate_max_body_bytes = 256
    await _publish_team_server(env, _team_server(env.team, issued_at=_now(-30)))
    new = keypair()
    response = await _rotate(
        env,
        new[1],
        {
            "team_server": _team_server(
                new, issued_at=_now(), server_url="https://coord.example/" + "x" * 300
            )
        },
    )
    assert response.status_code == 413, response.text
    assert await _team_key(env) == env.team[1]


@pytest.mark.asyncio
async def test_an_oversize_rotation_is_refused_before_the_body_is_parsed(
    controller_app,
):
    env = controller_app
    env.app.state.rotate_max_body_bytes = 64
    new = keypair()
    claims = {
        "domain": "local",
        "operation": "rotate_team_key",
        "name": "base",
        "new_team_did_key": new[1],
    }
    response = await send(
        env,
        "POST",
        f"{BASE}/rotate",
        claims,
        {"new_team_did_key": new[1], "pad": "x" * 200},
    )
    assert response.status_code == 413, response.text
