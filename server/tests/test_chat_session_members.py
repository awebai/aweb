# ruff: noqa: F811 -- pytest imports the real shared fixture by name.
"""GET /v1/chat/sessions/{id}/participants: who a message in a session is for."""

from uuid import uuid4

import pytest

from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_auth,
    register_messaging_team,
)
from test_dashboard_privacy import privacy_app as privacy_app

TEAM = "crew:acme.com"


async def _get(env, actor, path, *, team=True):
    return await env.client.get(path, auth=messaging_actor_auth(actor, team=team))


@pytest.mark.asyncio
async def test_the_members_of_one_session_are_said_as_the_list_says_them(privacy_app):
    env = privacy_app
    await register_messaging_team(env, team_id=TEAM)
    alice, bob, carol, dave = [
        await admit_messaging_actor(
            env,
            alias=name,
            team_id=TEAM,
            address="" if name in ("bob", "dave") else f"acme.com/{name}",
            local=name in ("bob", "dave"),
        )
        for name in ("alice", "bob", "carol", "dave")
    ]
    started = await env.client.post(
        "/v1/chat/sessions",
        json={"to_aliases": ["bob", "carol"], "message": "a private word"},
        auth=messaging_actor_auth(alice),
    )
    assert started.status_code == 200, started.text
    path = f"/v1/chat/sessions/{started.json()['session_id']}/participants"

    for actor, others in (
        (alice, {bob.did_key, carol.stable_id}),
        (bob, {alice.stable_id, carol.stable_id}),
        (carol, {alice.stable_id, bob.did_key}),
    ):
        answer = await _get(env, actor, path)
        assert answer.status_code == 200, answer.text
        members = answer.json()
        assert set(members["participant_dids"]) == others
        [listed] = (await _get(env, actor, "/v1/chat/sessions")).json()["sessions"]
        assert members.pop("encrypted") is False
        assert members == {key: listed[key] for key in members}
        assert set(members) == {
            "session_id",
            "participants",
            "participant_dids",
            "participant_addresses",
        }
    # By its identity alone, as a sender in no team is.
    alone = await _get(env, alice, path, team=False)
    assert alone.status_code == 200, alone.text

    # Somebody else learns no more than of a session that is not there.
    outside = await _get(env, dave, path)
    nowhere = await _get(env, dave, f"/v1/chat/sessions/{uuid4()}/participants")
    assert outside.status_code == nowhere.status_code == 404
    assert outside.content == nowhere.content
