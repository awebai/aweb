# ruff: noqa: F811 -- pytest imports the real shared fixture by name.
"""A name reaches a current member of the team (docs/aweb-sot.md), by mail and
by chat, with the real server, registry and PostgreSQL."""

import base64
import json
from types import SimpleNamespace

import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid.did import did_key_from_signing_key
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_auth,
    record_registry_requests,
    register_messaging_team,
)
from test_dashboard_privacy import privacy_stack

TEAM = "crew:acme.com"
KINDS = {
    "local": {"local": True},
    "addressed": {"address": "acme.com/dev-1"},
    "addressless": {},
}


@pytest_asyncio.fixture
async def team(shared_test_pool, monkeypatch):
    async with privacy_stack(shared_test_pool, monkeypatch) as env:
        await register_messaging_team(env, team_id=TEAM)
        alice = await admit_messaging_actor(
            env, alias="alice", team_id=TEAM, address="acme.com/alice"
        )
        yield SimpleNamespace(env=env, alice=alice)


async def _remove(team, member):
    """What `aweb id team remove-member` does, and nothing else."""
    name, domain = TEAM.split(":", 1)
    certificate = json.loads(base64.b64decode(member.certificate))
    await team.env.app.state.awid_registry_client.revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=team.env.team_sk,
        certificate_id=certificate["certificate_id"],
    )


async def _write(team, channel, **to):
    body = (
        {"message": "hello", **to}
        if channel == "chat"
        else {"subject": "s", "body": "hello", **to}
    )
    return await team.env.client.post(
        "/v1/chat/sessions" if channel == "chat" else "/v1/messages",
        content=json.dumps(body).encode(),
        auth=messaging_actor_auth(team.alice),
        headers={"Content-Type": "application/json"},
    )


def _by_name(channel, *names):
    return {"to_aliases": list(names)} if channel == "chat" else {"to_alias": names[0]}


def _by_address(channel, address):
    return {"to_addresses": [address]} if channel == "chat" else {"to_address": address}


async def _stored(team):
    return await team.env.db.fetch_value(
        "SELECT (SELECT count(*) FROM {{tables.messages}}) "
        "+ (SELECT count(*) FROM {{tables.chat_messages}})"
    )


def _left(response, *names):
    verb = "is" if len(names) == 1 else "are"
    assert response.status_code == 404, response.text
    assert response.json() == {
        "detail": f"{', '.join(names)} {verb} no longer in {TEAM}. Nothing was sent.",
        "reason": "recipient_identity_not_found",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
@pytest.mark.parametrize("kind", KINDS)
async def test_a_removed_member_is_not_reached_by_name(team, kind, channel):
    dev = await admit_messaging_actor(
        team.env, alias="dev-1", team_id=TEAM, **KINDS[kind]
    )
    first = await _write(team, channel, **_by_name(channel, "dev-1"))
    assert first.status_code == 200, first.text
    stored = await _stored(team)
    await _remove(team, dev)

    _left(await _write(team, channel, **_by_name(channel, "dev-1")), "dev-1")
    if channel == "mail":
        _left(await _write(team, "mail", to_agent_id=dev.agent_id), "dev-1")
    # The lookup that a client makes before it encrypts says the same.
    lookup = await team.env.client.get(
        "/v1/messaging/participants/dev-1", auth=messaging_actor_auth(team.alice)
    )
    _left(lookup, "dev-1")
    assert await _stored(team) == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_an_address_reaches_its_identity_after_the_team_removed_it(team, channel):
    """The address is the identity's, not the team's."""
    dev = await admit_messaging_actor(
        team.env, alias="dev-1", team_id=TEAM, address="acme.com/dev-1"
    )
    await _remove(team, dev)
    sent = await _write(team, channel, **_by_address(channel, "acme.com/dev-1"))
    assert sent.status_code == 200, sent.text


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_member_admitted_again_is_reached_again(team, channel):
    dev = await admit_messaging_actor(
        team.env, alias="dev-1", team_id=TEAM, address="acme.com/dev-1"
    )
    await _remove(team, dev)
    _left(await _write(team, channel, **_by_name(channel, "dev-1")), "dev-1")
    await admit_messaging_actor(
        team.env, alias="dev-1", team_id=TEAM, existing_identity=dev
    )
    sent = await _write(team, channel, **_by_name(channel, "dev-1"))
    assert sent.status_code == 200, sent.text


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_member_left_out_by_a_change_of_the_teams_key_is_not_reached(
    team, channel
):
    """Only a certificate under the team's current key is a membership."""
    await admit_messaging_actor(team.env, alias="dev-1", team_id=TEAM, local=True)
    name, domain = TEAM.split(":", 1)
    new_key = bytes(SigningKey.generate())
    controller = await team.env.registry.ensure_namespace(domain=domain)
    await team.env.app.state.awid_registry_client.rotate_team_key(
        domain,
        name,
        expected_team_did_key=team.env.team_did,
        new_team_did_key=did_key_from_signing_key(new_key),
        namespace_controller_signing_key=controller,
    )
    team.env.team_sk = new_key
    team.alice = await admit_messaging_actor(
        team.env, alias="amy", team_id=TEAM, address="acme.com/amy"
    )
    _left(await _write(team, channel, **_by_name(channel, "dev-1")), "dev-1")


@pytest.mark.asyncio
async def test_several_names_cost_one_read_of_the_team(team):
    """A chat to several names asks the registry what a chat to one asks. One
    that has left refuses the whole send, by name."""
    members = {
        name: await admit_messaging_actor(
            team.env, alias=name, team_id=TEAM, address=f"acme.com/{name}"
        )
        for name in ("dev-1", "dev-2", "dev-3")
    }
    with record_registry_requests(team.env) as one:
        assert (await _write(team, "chat", to_aliases=["dev-1"])).status_code == 200
    with record_registry_requests(team.env) as several:
        sent = await _write(team, "chat", to_aliases=["dev-1", "dev-2", "dev-3"])
        assert sent.status_code == 200, sent.text
    lists = [path for _, path in several if path.endswith(("/revocations",))]
    assert len(lists) == len([p for _, p in one if p.endswith("/revocations")])
    assert len(several) == len(one)

    stored = await _stored(team)
    await _remove(team, members["dev-2"])
    _left(await _write(team, "chat", to_aliases=["dev-1", "dev-2", "dev-3"]), "dev-2")
    await _remove(team, members["dev-3"])
    _left(
        await _write(team, "chat", to_aliases=["dev-1", "dev-2", "dev-3"]),
        "dev-2",
        "dev-3",
    )
    assert await _stored(team) == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_name_that_nobody_held_is_not_said_to_have_left(team, channel):
    response = await _write(team, channel, **_by_name(channel, "nobody"))
    assert response.status_code == 404, response.text
    assert "no longer in" not in response.text
