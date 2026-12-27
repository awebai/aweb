"""A removed member's name is reusable at connect (aweb-aein.38).

Real server, real registry, real database. The team revokes a member's
certificate at the registry; another key then connects with its name.
"""

import json
from dataclasses import replace
from uuid import uuid4

import httpx
from request_signing import team_auth
import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from aweb.application_state import application_registry_client
from awid.did import did_from_public_key
from awid.team_certificate import issue_team_certificate
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_auth,
    register_messaging_team,
)
from test_dashboard_privacy import TEAM, privacy_stack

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
    key, did, certificate = await _certified(env, register=register)
    return await _connect(env, key, did, certificate), key, did, certificate


async def _certified(env, *, register: bool = True):
    """A new key with a team certificate for NAME, as (signing key, did, certificate)."""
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
    return key, did, certificate


async def _connect(env, key, did, certificate):
    raw = json.dumps({"agent_type": "agent"}).encode()
    return await env.client.post(
        "/v1/connect",
        content=raw,
        auth=team_auth(bytes(key), did, TEAM, certificate),
        headers={"Content-Type": "application/json"},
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
async def test_a_member_whose_row_records_no_certificate_keeps_its_name(env):
    from aweb.routes.connect import connect_agent

    _, did, certificate = await _certified(env)
    held = await connect_agent(
        db=env.infra.get_manager("aweb"),
        cert_info={
            "team_id": TEAM,
            "alias": NAME,
            "did_key": did,
            "identity_scope": "local",
        },
        team_did_key=env.team_did,
        hostname="",
        workspace_path="",
        repo_origin="",
        human_name="",
        agent_type="agent",
    )
    assert (await _row(env, held["agent_id"]))["certificate_id"] is None
    await _revoke(env, certificate)

    response, _, _, _ = await _contender(env)

    assert response.status_code == 409 and response.json() == HELD, response.text
    kept = await _row(env, held["agent_id"])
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
        # The holder connects under a new certificate before the lock.
        await connect.connect_agent(
            db=db,
            cert_info={
                "team_id": TEAM,
                "alias": NAME,
                "did_key": old.did_key,
                "identity_scope": "local",
                "certificate_id": "reissued",
            },
            team_did_key=env.team_did,
            hostname="",
            workspace_path="",
            repo_origin="",
            human_name="",
            agent_type="agent",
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


async def _as(env, actor, method: str, path: str, payload=None):
    raw = b"" if payload is None else json.dumps(payload).encode()
    return await env.client.request(
        method,
        path,
        content=raw,
        auth=messaging_actor_auth(actor),
        headers={"Content-Type": "application/json"},
    )


@pytest.mark.asyncio
async def test_the_new_holder_reads_nothing_of_the_removed_member(env):
    sender = await admit_messaging_actor(env, alias="sender", team_id=TEAM, local=True)
    old = await admit_messaging_actor(env, alias=NAME, team_id=TEAM, local=True)
    mail = await _as(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_alias": NAME, "subject": "Before", "body": "for the first worker"},
    )
    assert mail.status_code == 200, mail.text
    conversation, message = mail.json()["conversation_id"], mail.json()["message_id"]
    chat = await _as(
        env,
        sender,
        "POST",
        "/v1/chat/sessions",
        {"to_dids": [old.did_key], "message": "first worker, a word"},
    )
    assert chat.status_code == 200, chat.text
    session = chat.json()["session_id"]
    inbox = await _as(env, old, "GET", "/v1/messages/inbox")
    assert message in inbox.text
    pending = await _as(env, old, "GET", "/v1/chat/pending")
    assert session in pending.text

    await _revoke(env, old.certificate)
    response, key, did, certificate = await _contender(env)
    assert response.status_code == 200, response.text
    new = replace(
        old,
        signing_key=bytes(key),
        did_key=did,
        certificate=certificate,
        agent_id=response.json()["agent_id"],
        workspace_id=response.json()["workspace_id"],
    )
    assert new.agent_id != old.agent_id

    for path in (
        "/v1/messages/inbox",
        "/v1/conversations",
        "/v1/chat/pending",
        "/v1/chat/sessions",
    ):
        seen = await _as(env, new, "GET", path)
        assert seen.status_code == 200, (path, seen.text)
        for old_id in (conversation, message, session):
            assert old_id not in seen.text, (path, seen.text)
        assert "first worker" not in seen.text, (path, seen.text)
    for path in (
        f"/v1/messages/{message}",
        f"/v1/messages/conversations/{conversation}",
        f"/v1/chat/sessions/{session}/messages",
    ):
        refused = await _as(env, new, "GET", path)
        assert refused.status_code in (403, 404), (path, refused.text)
        assert "first worker" not in refused.text

    # The removed member's own certificate is refused.
    gone = await _as(env, old, "GET", "/v1/messages/inbox")
    assert gone.status_code in (401, 403), gone.text

    # The old thread does not forward to the name's new holder, and says so.
    continued = await _as(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"conversation_id": conversation, "body": "more"},
    )
    assert continued.status_code == 410, continued.text
    assert continued.json()["detail"] == {
        "code": "participant_retired",
        "message": f"The participant you wrote to has left this team; {NAME} "
        f"now names a different member in {TEAM}",
    }
    fresh = await _as(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_alias": NAME, "subject": "After", "body": "new"},
    )
    assert fresh.status_code == 200, fresh.text
    inbox = await _as(env, new, "GET", "/v1/messages/inbox")
    assert fresh.json()["message_id"] in inbox.text and message not in inbox.text
