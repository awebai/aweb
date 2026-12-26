"""A thread's row names its team only to a current member of it (docs/mail-and-chat.md, "A thread's team")."""

import httpx
import pytest
from aweb.messaging.conversations import create_conversation
from aweb.messaging.thread_team import current_teams
from starlette.requests import Request
from test_dashboard_privacy import TEAM, _request, registered_privacy_app  # noqa: F401
from test_conversations_schema import _insert_agent
from test_request_auth_v2_http import v2_headers
from test_standing_gate_http import _revoke_current_certificate, _standing_setup

__all__ = ["registered_privacy_app"]

OTHER = "other:example.test"


def _status_unavailable(request, _response):
    if request.url.path.endswith("/status"):
        return httpx.Response(503, json={"detail": "unavailable"})
    return None


async def _thread(env, sender, reader, **into):
    sent = await _request(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_did": env.actors[reader].did, "subject": "S", "body": "B", **into},
    )
    assert sent.status_code == 200, sent.text
    return sent.json()["conversation_id"]


async def _row(env, alias, thread):
    read = await _request(env, alias, "GET", f"/v1/conversations/{thread}")
    assert read.status_code == 200, read.text
    return read.json()


@pytest.mark.asyncio
async def test_a_row_names_its_team_or_null(registered_privacy_app):
    env = registered_privacy_app
    thread = await _thread(env, "alice", "bob")
    assert (await _row(env, "bob", thread))["team_id"] == TEAM

    # One that was started in no team.
    alice, bob = env.actors["alice"], env.actors["bob"]
    of_none = await create_conversation(
        env.infra,
        conversation_type="mail",
        created_by_did=alice.did,
        initiator={
            "did": alice.did,
            "agent_id": str(alice.id),
            "alias": "alice",
            "current_did_key": alice.did,
            "transport_hint": "local",
        },
        recipients=[
            {
                "did": bob.did,
                "agent_id": str(bob.id),
                "alias": "bob",
                "current_did_key": bob.did,
                "transport_hint": "local",
            }
        ],
        team_id=None,
    )
    thread = str(of_none["conversation_id"])
    await _thread(env, "alice", "bob", conversation_id=thread)
    row = await _row(env, "bob", thread)
    assert "team_id" in row and row["team_id"] is None


@pytest.mark.asyncio
async def test_only_a_current_member_is_in_a_team(registered_privacy_app, monkeypatch):
    env = registered_privacy_app
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    request = Request({"type": "http", "app": env.app})
    carol = env.actors["carol"].did

    async def teams(did, *asked):
        return await current_teams(request, env.infra, did, asked)

    await _thread(env, "carol", "bob")
    await _thread(env, "bob", "carol")
    assert await teams(carol, TEAM, OTHER) == {TEAM: True, OTHER: False}
    # Somebody's row that only claims this ID makes nobody a member.
    claimed = "did:aw:claimed"
    await _insert_agent(
        env.db,
        team_id=TEAM,
        alias="claims",
        did_aw=claimed,
        address="example.test/claims",
    )
    assert await teams(claimed, TEAM) == {TEAM: False}

    # Not read is no answer: neither in the team nor out of it.
    env.registry.transport.fault = _status_unavailable
    try:
        assert await teams(carol, TEAM) == {}
    finally:
        env.registry.transport.fault = None
    await _revoke_current_certificate(env, "carol")
    assert await teams(carol, TEAM) == {TEAM: False}


@pytest.mark.asyncio
async def test_a_team_that_cannot_be_checked_is_left_out_of_the_row(
    registered_privacy_app, monkeypatch
):
    env = registered_privacy_app
    thread = await _thread(env, "bob", "alice")
    _registry, _follower, _handle, statement = await _standing_setup(env, monkeypatch)
    path = f"/v1/conversations/{thread}"

    async def row():
        read = await env.client.get(
            path,
            headers=v2_headers(env, "certificate", path=path, standing=[statement]),
        )
        assert read.status_code == 200, read.text
        return read.json()

    assert (await row())["team_id"] == TEAM
    env.registry.transport.fault = _status_unavailable
    try:
        assert "team_id" not in await row()
    finally:
        env.registry.transport.fault = None
