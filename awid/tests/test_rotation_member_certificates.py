"""A team-key change carries each kept member's new certificate.

The rotate request may name, for each active member certificate, its
replacement under the new key. AWID revokes the old certificate and registers
the new one in the rotation's own transaction, or changes nothing.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from test_certificates import _signed_certificate_blob
from test_controller_request_v2_http import keypair
from test_team_server_rotation import _rotate, _team_key, register_certificate


async def _old_certificate(env):
    await register_certificate(env)
    return await env.db.fetch_one(
        "SELECT certificate_id, member_did_key, alias FROM {{tables.team_certificates}} WHERE revoked_at IS NULL",
    )


def _replacement(old, signer, *, member_did_key=None, certificate_id=None):
    """old's member certificate signed by signer (key, did)."""
    return {
        "old_certificate_id": old["certificate_id"],
        "certificate": _signed_certificate_blob(
            signer[0],
            certificate_id=certificate_id or str(uuid4()),
            team_id="base:local",
            team_did_key=signer[1],
            member_did_key=member_did_key or old["member_did_key"],
            alias=old["alias"],
            lifetime="local",
        ),
    }


async def _active(env):
    rows = await env.db.fetch_all(
        "SELECT certificate_id, certificate FROM {{tables.team_certificates}} WHERE revoked_at IS NULL"
    )
    return {row["certificate_id"]: row["certificate"] for row in rows}


@pytest.mark.asyncio
async def test_rotation_replaces_each_named_member_certificate(controller_app):
    env = controller_app
    old = await _old_certificate(env)
    new = keypair()
    member = _replacement(old, new)

    response = await _rotate(env, new[1], member_certificates=[member])

    assert response.status_code == 200, response.text
    assert await _team_key(env) == new[1]
    active = await _active(env)
    assert list(active.values()) == [member["certificate"]]
    assert old["certificate_id"] not in active


@pytest.mark.parametrize(
    "change", ["old_key", "other_member", "unknown_old", "member_record"]
)
@pytest.mark.asyncio
async def test_a_member_change_that_does_not_hold_changes_nothing(
    controller_app, change
):
    env = controller_app
    old = await _old_certificate(env)
    old_key = await _team_key(env)
    new = keypair()
    if change == "old_key":
        member = _replacement(old, env.team)
    elif change == "other_member":
        member = _replacement(old, new, member_did_key=keypair()[1])
    elif change == "unknown_old":
        member = dict(_replacement(old, new), old_certificate_id=str(uuid4()))
    else:
        # The member custody and person records are gone; a change carrying
        # one is malformed.
        member = dict(_replacement(old, new), custody={"record": {}, "signature": "s"})

    response = await _rotate(env, new[1], member_certificates=[member])

    detail = response.json()["detail"]
    if change == "member_record":
        assert response.status_code == 422, response.text
        assert detail[0]["type"] == "extra_forbidden"
    else:
        expected = {
            "old_key": (422, "certificate team_did_key does not match registration"),
            "other_member": (
                422,
                "certificate member_did_key does not match registration",
            ),
            "unknown_old": (409, "member_certificate_not_active"),
        }[change]
        assert (
            response.status_code,
            detail["code"] if isinstance(detail, dict) else detail,
        ) == expected, response.text
    assert await _team_key(env) == old_key
    assert list(await _active(env)) == [old["certificate_id"]]


@pytest.mark.asyncio
async def test_a_reader_pages_through_the_members_of_one_key_change(controller_app):
    """They share one position in the team's list of revocations, so a page
    that ends among them goes on with the next of them."""
    env = controller_app

    async def change_key():
        old = await env.db.fetch_all(
            "SELECT certificate_id, member_did_key, alias"
            " FROM {{tables.team_certificates}} WHERE revoked_at IS NULL"
        )
        new = keypair()
        response = await _rotate(
            env, new[1], member_certificates=[_replacement(row, new) for row in old]
        )
        assert response.status_code == 200, response.text
        env.team = new
        return {row["certificate_id"] for row in old}

    async def page(**params):
        response = await env.client.get(
            "/v1/namespaces/local/teams/base/revocations", params=params
        )
        assert response.status_code == 200, response.text
        return response.json()

    await register_certificate(env)
    await change_key()
    position = (await page())["position"]
    for _ in range(4):
        await register_certificate(env)
    replaced = await change_key()
    assert len(replaced) == 5

    read, cursor = [], {}
    while True:
        answer = await page(after=position, limit=2, **cursor)
        assert answer["after"] == position
        read += [row["certificate_id"] for row in answer["revocations"]]
        if not answer["has_more"]:
            break
        cursor = {"cursor": answer["next_cursor"]}
    assert len(read) == 5
    assert set(read) == replaced
