"""One standing certificate for each member of a team, and what comes after one.

docs/awid-sot.md, "Register a certificate" and "revocations": a member who has
a standing certificate is issued again by one act that names it, and a revoked
certificate says which one the member has next.
"""

import asyncio

import pytest
from awid.did import stable_id_from_did_key
from rotation_race_harness import blocked_backend
from test_controller_request_v2_http import certificate_body, keypair, send
from test_rotation_member_certificates import _replacement
from test_team_recreation_revocations import _create_team_with_key
from test_team_server_rotation import BASE, _rotate

pytestmark = pytest.mark.asyncio


async def _register(env, body, **extra):
    claims = {
        "domain": "local",
        "operation": "register_certificate",
        "team_name": "base",
        "certificate_id": body["certificate_id"],
    }
    return await send(
        env, "POST", f"{BASE}/certificates", claims, {**body, **extra}, signer=env.team
    )


async def _registered(env, body, **extra):
    response = await _register(env, body, **extra)
    assert response.status_code == 200, response.text
    return body["certificate_id"]


async def _revoke(env, certificate_id):
    claims = {
        "domain": "local",
        "operation": "revoke_certificate",
        "team_name": "base",
        "certificate_id": certificate_id,
    }
    response = await send(
        env,
        "POST",
        f"{BASE}/certificates/revoke",
        claims,
        {"certificate_id": certificate_id},
        signer=env.team,
    )
    assert response.status_code == 200, response.text


async def _refused(env, body, code, **extra):
    """The refusal, which changes nothing."""
    before = await _rows(env)
    response = await _register(env, body, **extra)
    assert response.status_code == 409, response.text
    detail = response.json()["detail"]
    assert detail["code"] == code, detail
    assert await _rows(env) == before
    return detail


async def _rows(env):
    return await env.db.fetch_all(
        "SELECT * FROM {{tables.team_certificates}} ORDER BY id"
    )


async def _list(env, **params):
    response = await env.client.get(f"{BASE}/revocations", params=params)
    assert response.status_code == 200, response.text
    return response.json()


async def _replaced_by(env):
    """What the list says, and each certificate's own status says the same."""
    said = {
        entry["certificate_id"]: entry["replaced_by"]
        for entry in (await _list(env))["revocations"]
    }
    for certificate_id, replaced_by in said.items():
        status = await env.client.get(f"{BASE}/certificates/{certificate_id}/status")
        if status.status_code == 200:
            assert status.json()["replaced_by"] == replaced_by
    return said


async def _status(env, certificate_id):
    response = await env.client.get(f"{BASE}/certificates/{certificate_id}/status")
    assert response.status_code == 200, response.text
    return response.json()


async def _invalidated(env):
    return await env.db.fetch_value(
        "SELECT count(*) FROM {{tables.standing_feed_entries}}"
    )


@pytest.mark.parametrize("permanent", [False, True])
async def test_a_member_is_issued_again_in_one_act(controller_app, permanent):
    env = controller_app
    member = keypair()
    did_aw = stable_id_from_did_key(member[1]) if permanent else None
    first = await _registered(
        env, certificate_body(env, alias="one", member=member, did_aw=did_aw)
    )
    again = certificate_body(env, alias="two", member=member, did_aw=did_aw)
    refused = await _refused(env, again, "member_has_certificate")
    assert (refused["alias"], refused["certificate_id"]) == ("one", first)

    invalidated = await _invalidated(env)
    second = await _registered(env, again, replaces=first)
    assert await _replaced_by(env) == {first: second}
    assert (await _status(env, second))["replaced_by"] is None
    assert await _invalidated(env) == invalidated + 1

    # The same name is the same rule, and the same request sent again is told
    # that it was done.
    same = certificate_body(env, alias="two", member=member, did_aw=did_aw)
    await _refused(env, same, "member_has_certificate")
    await _refused(env, again, "certificate_already_registered", replaces=first)
    third = await _registered(env, same, replaces=second)
    assert await _replaced_by(env) == {first: second, second: third}


async def test_a_new_key_is_linked_by_name_or_by_the_permanent_id(controller_app):
    env = controller_app
    old, new = keypair(), keypair()
    first = await _registered(env, certificate_body(env, alias="local", member=old))
    second = await _registered(
        env, certificate_body(env, alias="local", member=new), replaces=first
    )
    # That member's key gets a permanent ID, and the ID gets another key.
    did_aw = stable_id_from_did_key(new[1])
    third = await _registered(
        env,
        certificate_body(env, alias="kept", member=new, did_aw=did_aw),
        replaces=second,
    )
    fourth = await _registered(
        env, certificate_body(env, alias="kept", did_aw=did_aw), replaces=third
    )
    assert await _replaced_by(env) == {first: second, second: third, third: fourth}


async def test_only_the_members_own_standing_certificate_is_replaced(controller_app):
    env = controller_app
    member, other = keypair(), keypair()
    member_id, other_id = (stable_id_from_did_key(k[1]) for k in (member, other))
    first = await _registered(
        env, certificate_body(env, alias="m", member=member, did_aw=member_id)
    )
    others = await _registered(
        env, certificate_body(env, alias="o", member=other, did_aw=other_id)
    )
    local = await _registered(env, certificate_body(env, alias="l"))
    revoked = await _registered(env, certificate_body(env, alias="r"))
    await _revoke(env, revoked)

    again = certificate_body(env, alias="again", member=member, did_aw=member_id)
    for named in (others, local, revoked, "no-such-certificate"):
        await _refused(env, again, "replaces_another_member", replaces=named)
    # A permanent ID does not turn into its bare key, or into another ID.
    bare = certificate_body(env, alias="again", member=member)
    await _refused(env, bare, "replaces_another_member", replaces=first)
    second = await _registered(env, again, replaces=first)
    await _refused(env, again, "certificate_already_registered", replaces=first)
    late = certificate_body(env, alias="late", member=member, did_aw=member_id)
    await _refused(env, late, "replaces_another_member", replaces=first)
    assert await _replaced_by(env) == {first: second, revoked: None}


async def test_a_member_taken_in_again_is_heard_by_a_reader_that_read_past(
    controller_app,
):
    env = controller_app
    member = keypair()
    first = await _registered(env, certificate_body(env, alias="m", member=member))
    await _revoke(env, first)
    ended = await _list(env)
    assert [e["replaced_by"] for e in ended["revocations"]] == [None]
    unrelated = await _registered(env, certificate_body(env, alias="other"))
    assert (await _list(env, after=ended["position"]))["revocations"] == []

    second = await _registered(env, certificate_body(env, alias="m2", member=member))
    changed = await _list(env, after=ended["position"])
    assert changed["after"] == ended["position"]
    assert [
        (e["certificate_id"], e["replaced_by"]) for e in changed["revocations"]
    ] == [(first, second)]
    assert (
        changed["revocations"][0]["revoked_at"] == ended["revocations"][0]["revoked_at"]
    )
    assert unrelated != second


async def test_the_members_own_key_wins_over_a_name(controller_app):
    """A key that was registered in the place of a member's, and then removed,
    does not stay their successor."""
    env = controller_app
    owner, stranger = keypair(), keypair()
    first = await _registered(env, certificate_body(env, alias="m", member=owner))
    second = await _registered(
        env, certificate_body(env, alias="m", member=stranger), replaces=first
    )
    await _revoke(env, second)
    before = await _list(env)
    assert await _replaced_by(env) == {first: second, second: None}
    third = await _registered(env, certificate_body(env, alias="m", member=owner))
    assert await _replaced_by(env) == {first: third, second: None}
    changed = await _list(env, after=before["position"])
    assert [e["certificate_id"] for e in changed["revocations"]] == [first]


async def test_a_change_of_the_teams_key(controller_app):
    env = controller_app
    named, left_out = keypair(), keypair()
    first = certificate_body(env, alias="named", member=named)
    await _registered(env, first)
    omitted = await _registered(
        env, certificate_body(env, alias="omitted", member=left_out)
    )
    new = keypair()
    change = _replacement(first, new)
    response = await _rotate(env, new[1], member_certificates=[change])
    assert response.status_code == 200, response.text
    env.team = new
    replaced_by = await _replaced_by(env)
    second = replaced_by.pop(first["certificate_id"])
    assert replaced_by == {}
    assert (await _status(env, second))["status"] == "active"

    # The one left out has no standing certificate: nothing to replace, and
    # nothing in the way of a new one.
    again = certificate_body(env, alias="omitted-2", member=left_out)
    await _refused(env, again, "replaces_another_member", replaces=omitted)
    await _registered(env, again)


async def test_a_team_made_again_under_the_same_name(controller_app):
    env = controller_app
    member = keypair()
    first = await _registered(env, certificate_body(env, alias="m", member=member))
    await _revoke(env, first)
    response = await send(
        env,
        "DELETE",
        BASE,
        {"domain": "local", "operation": "delete_team", "team_name": "base"},
    )
    assert response.status_code == 200, response.text
    await _create_team_with_key(
        env.client, env.controller[0], env.controller[1], "local", "base", env.team[1]
    )
    assert await _replaced_by(env) == {first: None}
    second = await _registered(env, certificate_body(env, alias="m", member=member))
    assert await _replaced_by(env) == {first: second}


async def test_two_requests_at_once_give_one_certificate(controller_app):
    env = controller_app
    member = keypair()
    bodies = [certificate_body(env, alias=a, member=member) for a in ("a", "b")]
    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as hold:
            await hold.fetch_one(
                "SELECT 1 FROM {{tables.teams}} WHERE name = 'base' FOR UPDATE"
            )
            holder = await hold.fetch_value("SELECT pg_backend_pid()")
            first = tasks.create_task(_register(env, bodies[0]))
            waiting = await blocked_backend(env.db, blocked_by=holder, request=first)
            second = tasks.create_task(_register(env, bodies[1]))
            await blocked_backend(env.db, blocked_by=waiting, request=second)
    answers = [first.result(), second.result()]
    assert sorted(a.status_code for a in answers) == [200, 409]
    refused = next(a for a in answers if a.status_code == 409)
    assert refused.json()["detail"]["code"] == "member_has_certificate"
