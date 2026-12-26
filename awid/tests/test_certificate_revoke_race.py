"""Certificate revocation races the actual team-key rotation and delete routes.

Revocation requires the team controller's signature (docs/awid-sot.md,
certificate revoke). The check must hold at the write: a key the namespace
controller has rotated out may not revoke after the rotation commits.
"""

import pytest
from rotation_race_harness import paused_rotation
from test_certificate_rotation_race import _registration, _rotate
from test_controller_request_v2_http import keypair, send

BASE = "/v1/namespaces/local/teams/base"


async def _registered_certificate(env):
    cert_id, register = await _registration(env)
    response = await register()
    assert response.status_code == 200, response.text
    return cert_id


def _revoke(env, cert_id, signer):
    return lambda: send(
        env,
        "POST",
        f"{BASE}/certificates/revoke",
        {
            "domain": "local",
            "operation": "revoke_certificate",
            "team_name": "base",
            "certificate_id": cert_id,
        },
        {"certificate_id": cert_id},
        signer=signer,
    )


async def _status(env, cert_id):
    response = await env.client.get(f"{BASE}/certificates/{cert_id}/status")
    assert response.status_code == 200, response.text
    return response.json()["status"]


@pytest.mark.asyncio
async def test_revocation_by_a_key_rotated_out_meanwhile_is_refused(controller_app):
    env = controller_app
    cert_id = await _registered_certificate(env)
    old_team = env.team
    new = keypair()
    async with paused_rotation(
        env.db, domain="local", name="base", rotate=lambda: _rotate(env, new[1])
    ) as barrier:
        # Signed by the key the paused rotation is replacing: it must wait for
        # the rotation's team lock, then find its signer no longer the key.
        pending = await barrier.start_competing(_revoke(env, cert_id, old_team))
    rotation, revocation = barrier.rotation.result(), pending.result()

    assert rotation.status_code == 200, rotation.text
    assert rotation.json()["team_did_key"] == new[1]
    assert revocation.status_code == 403, revocation.text
    assert await _status(env, cert_id) == "active"


@pytest.mark.asyncio
async def test_revocation_by_the_rotated_in_key_after_rotation_is_accepted(
    controller_app,
):
    env = controller_app
    cert_id = await _registered_certificate(env)
    new = keypair()
    rotation = await _rotate(env, new[1])
    assert rotation.status_code == 200, rotation.text

    revocation = await _revoke(env, cert_id, new)()

    assert revocation.status_code == 200, revocation.text
    answer = revocation.json()
    assert answer.pop("revoked_at")
    assert answer == {"revoked": True, "certificate_id": cert_id, "keys": []}
    assert await _status(env, cert_id) == "revoked"


@pytest.mark.asyncio
async def test_revocation_by_the_current_key_with_no_rotation_is_accepted(
    controller_app,
):
    env = controller_app
    cert_id = await _registered_certificate(env)

    revocation = await _revoke(env, cert_id, env.team)()

    assert revocation.status_code == 200, revocation.text
    assert await _status(env, cert_id) == "revoked"


@pytest.mark.asyncio
async def test_revocation_waits_for_a_paused_delete_and_finds_no_team(
    controller_app,
):
    # Delete refuses while any certificate is unrevoked, so a revocation that
    # could change anything never races a successful delete. What remains is
    # lock order: a revocation reaching a team the delete holds waits for it,
    # and then finds no live team, never a deleted one to write under.
    env = controller_app
    cert_id = await _registered_certificate(env)
    first = await _revoke(env, cert_id, env.team)()
    assert first.status_code == 200, first.text

    async def delete():
        return await send(
            env,
            "DELETE",
            BASE,
            {"domain": "local", "operation": "delete_team", "team_name": "base"},
            None,
        )

    async with paused_rotation(
        env.db, domain="local", name="base", rotate=delete
    ) as barrier:
        pending = await barrier.start_competing(_revoke(env, cert_id, env.team))
    deletion, revocation = barrier.rotation.result(), pending.result()

    assert deletion.status_code == 200, deletion.text
    assert revocation.status_code == 404, revocation.text
    assert revocation.json() == {"detail": "Team not found"}
