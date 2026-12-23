"""A removed member's name is reusable at connect (aweb-aein.38).

Real server, real registry, real database. The team revokes a member's
certificate at the registry; another key then connects with its name.
"""

import json
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from aweb.application_state import application_registry_client
from awid.did import did_from_public_key
from awid.team_certificate import issue_team_certificate
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import TEAM, privacy_stack
from test_messages_http import _signed_team_headers

NAME = "worker"
HELD = {
    "detail": {
        "code": "alias_active",
        "message": f"alias {NAME!r} is already in use by another active agent in team {TEAM}",
    }
}


@pytest_asyncio.fixture
async def env(shared_test_pool, monkeypatch):
    async with privacy_stack(shared_test_pool, monkeypatch) as stack:
        await register_messaging_team(stack, team_id=TEAM)
        yield stack


async def _revoke(env, certificate: str, *, team_id: str = TEAM) -> None:
    name, domain = team_id.split(":", 1)
    await application_registry_client(env.app.state).revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=_certificate_id(certificate),
    )


def _certificate_id(certificate: str) -> str:
    import base64

    return json.loads(base64.b64decode(certificate))["certificate_id"]


async def _contender(env, *, register: bool = True):
    """Another key's connect under NAME, as (response, signing key, did, certificate)."""
    key = SigningKey.generate()
    did = did_from_public_key(bytes(key.verify_key))
    fields, certificate = issue_team_certificate(
        team_id=TEAM,
        team_signing_key=env.team_sk,
        member_did_key=did,
        alias=NAME,
        identity_scope="local",
        member_did_aw="",
        member_address="",
        certificate_id=f"contender-{uuid4()}",
    )
    if register:
        name, domain = TEAM.split(":", 1)
        await application_registry_client(env.app.state).register_team_certificate(
            domain,
            name,
            team_controller_signing_key=env.team_sk,
            certificate_id=fields["certificate_id"],
            member_did_key=did,
            member_did_aw="",
            member_address="",
            alias=NAME,
            identity_scope="local",
            certificate=certificate,
        )
    return await _connect(env, key, did, certificate), key, did, certificate


async def _connect(env, key, did, certificate):
    raw = json.dumps({"agent_type": "agent"}).encode()
    return await env.client.post(
        "/v1/connect",
        content=raw,
        headers={
            **_signed_team_headers(bytes(key), did, TEAM, certificate, raw),
            "Content-Type": "application/json",
        },
    )


async def _row(env, agent_id):
    return await env.db.fetch_one(
        "SELECT status, deleted_at, certificate_id FROM {{tables.agents}} WHERE agent_id = $1::uuid",
        agent_id,
    )


async def _live_workspaces(env, agent_id) -> int:
    return await env.db.fetch_value(
        "SELECT COUNT(*) FROM {{tables.workspaces}} WHERE agent_id = $1::uuid AND deleted_at IS NULL",
        agent_id,
    )


@pytest.mark.asyncio
async def test_a_removed_members_name_goes_to_a_new_agent(env):
    old = await admit_messaging_actor(env, alias=NAME, team_id=TEAM, local=True)
    await _revoke(env, old.certificate)

    response, _, _, _ = await _contender(env)

    assert response.status_code == 200, response.text
    connected = response.json()
    assert connected["alias"] == NAME
    assert connected["agent_id"] != old.agent_id
    assert connected["workspace_id"] != old.workspace_id
    retired = await _row(env, old.agent_id)
    assert retired["status"] == "retired" and retired["deleted_at"] is not None
    assert await _live_workspaces(env, old.agent_id) == 0
    assert await _live_workspaces(env, connected["agent_id"]) == 1


@pytest.mark.asyncio
async def test_a_member_with_a_current_certificate_keeps_its_name(env):
    old = await admit_messaging_actor(env, alias=NAME, team_id=TEAM, local=True)

    # The registry holds one active certificate per name, so this one is not
    # registered; the server decides on the holder's own certificate.
    response, _, _, _ = await _contender(env, register=False)

    assert response.status_code == 409 and response.json() == HELD, response.text
    kept = await _row(env, old.agent_id)
    assert kept["status"] == "active" and kept["deleted_at"] is None
    assert await _live_workspaces(env, old.agent_id) == 1


@pytest.mark.asyncio
async def test_a_member_the_registry_does_not_list_keeps_its_name(env):
    held, _, _, _ = await _contender(env, register=False)
    assert held.status_code == 200, held.text

    response, _, _, _ = await _contender(env)

    assert response.status_code == 409 and response.json() == HELD, response.text
    kept = await _row(env, held.json()["agent_id"])
    assert kept["status"] == "active" and kept["deleted_at"] is None


@pytest.mark.asyncio
async def test_an_unreadable_registry_does_not_free_the_name(env, monkeypatch):
    old = await admit_messaging_actor(env, alias=NAME, team_id=TEAM, local=True)
    await _revoke(env, old.certificate)
    client = application_registry_client(env.app.state)

    async def unreachable(*args, **kwargs):
        raise httpx.ConnectError("registry unreachable")

    key = SigningKey.generate()
    did = did_from_public_key(bytes(key.verify_key))
    _, certificate = issue_team_certificate(
        team_id=TEAM,
        team_signing_key=env.team_sk,
        member_did_key=did,
        alias=NAME,
        identity_scope="local",
        member_did_aw="",
        member_address="",
        certificate_id=f"contender-{uuid4()}",
    )
    monkeypatch.setattr(type(client), "list_team_certificates_fresh", unreachable)
    response = await _connect(env, key, did, certificate)

    assert response.status_code == 503, response.text
    assert response.json()["detail"]["code"] == "evidence_unavailable"
    assert response.headers["Retry-After"] == "5"
    kept = await _row(env, old.agent_id)
    assert kept["status"] == "active" and kept["deleted_at"] is None


@pytest.mark.asyncio
async def test_a_holder_that_changed_after_the_read_keeps_its_name(env, monkeypatch):
    from aweb.routes import connect

    old = await admit_messaging_actor(env, alias=NAME, team_id=TEAM, local=True)
    await _revoke(env, old.certificate)
    read = connect.removed_name_holder

    async def read_then_change(db, registry_client, **scope):
        holder = await read(db, registry_client, **scope)
        assert holder is not None
        await db.execute(
            "UPDATE {{tables.agents}} SET certificate_id = 'reissued' WHERE agent_id = $1",
            holder.agent_id,
        )
        return holder

    monkeypatch.setattr(connect, "removed_name_holder", read_then_change)
    response, _, _, _ = await _contender(env)

    assert response.status_code == 409 and response.json() == HELD, response.text
    kept = await _row(env, old.agent_id)
    assert kept["status"] == "active" and kept["deleted_at"] is None
    assert kept["certificate_id"] == "reissued"


@pytest.mark.asyncio
async def test_removal_from_one_team_frees_the_name_there_only(env):
    other = f"other-{uuid4().hex[:8]}:example.test"
    await register_messaging_team(env, team_id=other)
    old = await admit_messaging_actor(env, alias=NAME, team_id=TEAM, local=True)
    elsewhere = await admit_messaging_actor(
        env, alias=NAME, team_id=other, local=True, signing_key=old.signing_key
    )
    await _revoke(env, old.certificate)

    response, _, _, _ = await _contender(env)

    assert response.status_code == 200, response.text
    assert (await _row(env, old.agent_id))["status"] == "retired"
    kept = await _row(env, elsewhere.agent_id)
    assert kept["status"] == "active" and kept["deleted_at"] is None
    assert await _live_workspaces(env, elsewhere.agent_id) == 1
