# ruff: noqa: F811 -- pytest imports the real shared fixture by name.
"""A name reaches a current member of the team (docs/aweb-sot.md), by mail and
by chat, with the real server, registry and PostgreSQL."""

import base64
import json
from datetime import datetime, timezone
from contextlib import contextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi.responses import JSONResponse
from nacl.signing import SigningKey

from aweb.messaging.participants import messaging_participants_by_aliases
from aweb.messaging.refusals import RecipientRegistryUnavailable
from awid.did import did_key_from_signing_key
from awid.signing import canonical_json_bytes, sign_message
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_auth,
    record_registry_requests,
    register_messaging_team,
)
from request_signing import identity_auth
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


async def _remove(team, member, *, team_id=TEAM):
    """What `aweb id team remove-member` does, and nothing else."""
    name, domain = team_id.split(":", 1)
    certificate = json.loads(base64.b64decode(member.certificate))
    await team.env.app.state.awid_registry_client.revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=team.env.team_sk,
        certificate_id=certificate["certificate_id"],
    )


@contextmanager
def _registry_cannot_say(team):
    """The registry answers 503 for every team's revocations."""
    app = team.env.registry_app
    original = app.middleware_stack or app.build_middleware_stack()

    async def refuse(scope, receive, send):
        if scope.get("type") == "http" and scope["path"].endswith("/revocations"):
            return await JSONResponse({"detail": "away"}, 503)(scope, receive, send)
        await original(scope, receive, send)

    app.middleware_stack = refuse
    try:
        yield
    finally:
        app.middleware_stack = original


async def _find(team, names):
    return await messaging_participants_by_aliases(
        team.env.infra,
        team_id=TEAM,
        aliases=names,
        selected_team_id=TEAM,
        registry_client=team.env.app.state.awid_registry_client,
    )


async def _write(team, channel, *, writer=None, **to):
    body = (
        {"message": "hello", **to}
        if channel == "chat"
        else {"subject": "s", "body": "hello", **to}
    )
    return await team.env.client.post(
        "/v1/chat/sessions" if channel == "chat" else "/v1/messages",
        content=json.dumps(body).encode(),
        auth=messaging_actor_auth(writer or team.alice),
        headers={"Content-Type": "application/json"},
    )


async def _write_signed(team, **to):
    """A mail whose signed bytes name the recipient, as the client's do."""
    signed = canonical_json_bytes(
        {
            "type": "mail",
            "from": team.alice.address,
            "from_did": team.alice.did_key,
            "from_stable_id": team.alice.stable_id,
            "to": to["to_address"],
            "to_stable_id": to["to_stable_id"],
            "subject": "s",
            "body": "hello",
            "priority": "normal",
            "message_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    )
    claims = json.loads(signed)
    return await _write(
        team,
        "mail",
        **to,
        from_did=team.alice.did_key,
        message_id=claims["message_id"],
        timestamp=claims["timestamp"],
        signed_payload=signed.decode(),
        signature=sign_message(team.alice.signing_key, signed),
    )


async def _write_from_no_team(team, **to):
    """A mail from a registered identity that is in no team."""
    key = SigningKey.generate()
    did_key = did_key_from_signing_key(bytes(key))
    registered = await team.env.app.state.awid_registry_client.register_did(
        did_key, bytes(key)
    )
    return await team.env.client.post(
        "/v1/messages",
        content=json.dumps({"subject": "s", "body": "hello", **to}).encode(),
        auth=identity_auth(bytes(key), did_key, registered.did_aw),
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
    verb = "is not a current member" if len(names) == 1 else "are not current members"
    assert response.status_code == 404, response.text
    assert response.json() == {
        "detail": f"{', '.join(names)} {verb} of {TEAM}. Nothing was sent.",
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
        outside = await _write_from_no_team(team, to_agent_id=dev.agent_id)
        assert outside.status_code == 404, outside.text
        assert "dev-1" not in outside.text and TEAM not in outside.text
    # The lookup that a client makes before it encrypts says the same.
    lookup = await team.env.client.get(
        "/v1/messaging/participants/dev-1", auth=messaging_actor_auth(team.alice)
    )
    _left(lookup, "dev-1")
    assert await _stored(team) == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
@pytest.mark.parametrize("kind", ["local", "addressless"])
async def test_a_removed_member_is_not_reached_by_domain_and_name(team, kind, channel):
    """Nobody holds acme.com/dev-1, so it can only mean the team's member."""
    dev = await admit_messaging_actor(
        team.env, alias="dev-1", team_id=TEAM, **KINDS[kind]
    )
    to = _by_address(channel, "acme.com/dev-1")
    first = await _write(team, channel, **to)
    assert first.status_code == 200, first.text
    stored = await _stored(team)
    await _remove(team, dev)

    _left(await _write(team, channel, **to), "dev-1")
    if channel == "mail":
        outside = await _write_from_no_team(team, **to)
        assert outside.status_code == 404, outside.text
        assert TEAM not in outside.text
    assert await _stored(team) == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_the_holder_of_the_address_is_reached_and_not_the_removed_member(
    team, channel
):
    dev = await admit_messaging_actor(team.env, alias="dev-1", team_id=TEAM, local=True)
    await _remove(team, dev)
    await register_messaging_team(team.env, team_id="other:acme.com")
    holder = await admit_messaging_actor(
        team.env, alias="dev-1", team_id="other:acme.com", address="acme.com/dev-1"
    )
    sent = await _write(team, channel, **_by_address(channel, "acme.com/dev-1"))
    assert sent.status_code == 200, sent.text
    if channel == "mail":
        to = await team.env.db.fetch_value("SELECT to_did FROM {{tables.messages}}")
        assert to == holder.stable_id
    else:
        rows = await team.env.db.fetch_all(
            "SELECT did FROM {{tables.chat_participants}}"
        )
        assert {row["did"] for row in rows} == {holder.stable_id, team.alice.stable_id}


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
    """Only a certificate under the team's current key is a membership. The
    member may have a new one and not have connected with it: nobody says that
    the team removed it."""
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
    stored = await _stored(team)
    refused = await _write(team, channel, **_by_name(channel, "dev-1"))
    assert refused.status_code == 404, refused.text
    assert "ask it to reconnect" in refused.text
    assert "Nothing was sent" not in refused.text
    assert await _stored(team) == stored


@pytest.mark.asyncio
async def test_several_names_cost_one_read_of_the_team(team):
    """One read of the team's list for one name or for three. A name that has
    left refuses the whole send, and is named."""
    members = {
        name: await admit_messaging_actor(
            team.env, alias=name, team_id=TEAM, address=f"acme.com/{name}"
        )
        for name in ("dev-1", "dev-2", "dev-3")
    }
    reads = []
    for names in (["dev-1"], ["dev-1", "dev-2", "dev-3"]):
        # This fixture's client keeps no cache, so each question is a request.
        with record_registry_requests(team.env) as requests:
            found = await _find(team, names)
        assert [row["alias"] for row in found] and len(found) == len(names)
        reads.append([path for _, path in requests])
    assert reads[0] == reads[1] and len(reads[0]) == 1, reads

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
    assert "Nothing was sent" not in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_a_standing_that_cannot_be_read_is_a_retry_not_a_delivery(team, channel):
    """Asked of the name itself too, since the sender's own request needs the
    same list and is refused first."""
    await admit_messaging_actor(
        team.env, alias="dev-1", team_id=TEAM, address="acme.com/dev-1"
    )
    stored = await _stored(team)
    with _registry_cannot_say(team):
        with pytest.raises(RecipientRegistryUnavailable) as refused:
            await _find(team, ["dev-1"])
        assert refused.value.status_code == 503
        response = await _write(team, channel, **_by_name(channel, "dev-1"))
        assert response.status_code == 503, response.text
        assert response.json()["reason"] == "recipient_registry_unavailable"
    assert await _stored(team) == stored
    again = await _write(team, channel, **_by_name(channel, "dev-1"))
    assert again.status_code == 200, again.text


@pytest.mark.asyncio
async def test_an_identity_in_two_teams_is_reached_while_it_is_in_one(team):
    """dev-1 of two teams of the domain is one identity, with no address of its
    own. It is reached by the domain and its name while one of them has it."""
    other = "other:acme.com"
    await register_messaging_team(team.env, team_id=other)
    first = await admit_messaging_actor(team.env, alias="dev-1", team_id=TEAM)
    second = await admit_messaging_actor(
        team.env, alias="dev-1", team_id=other, existing_identity=first
    )
    assert first.stable_id == second.stable_id
    to = {"to_address": "acme.com/dev-1"}
    stable = {**to, "to_stable_id": first.stable_id}

    for removed in (None, first):
        if removed is not None:
            await _remove(team, removed)
        sent = await _write_signed(team, **stable)
        assert sent.status_code == 200, sent.text

    stored = await _stored(team)
    # Alice's team has removed dev-1, and says so to a sender who does not name
    # the identity; that another team still has it is not said.
    _left(await _write(team, "mail", **to), "dev-1")
    await _remove(team, second, team_id=other)
    _left(await _write_signed(team, **stable), "dev-1")
    _left(await _write(team, "mail", **to), "dev-1")
    assert await _stored(team) == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["mail", "chat"])
async def test_another_team_is_not_told_who_was_removed(team, channel):
    """To a caller of another team of the domain, a name that this team removed
    is one that nobody ever held."""
    other = "other:acme.com"
    await register_messaging_team(team.env, team_id=other)
    olga = await admit_messaging_actor(
        team.env, alias="olga", team_id=other, address="acme.com/olga"
    )
    dev = await admit_messaging_actor(team.env, alias="dev-1", team_id=TEAM, local=True)
    await _remove(team, dev)
    stored = await _stored(team)
    for to in (
        lambda name: _by_name(channel, f"crew~{name}"),
        lambda name: _by_address(channel, f"acme.com/{name}"),
    ):
        removed = await _write(team, channel, writer=olga, **to("dev-1"))
        never = await _write(team, channel, writer=olga, **to("dev-9"))
        assert removed.status_code == never.status_code == 404, removed.text
        assert _anonymous(removed) == _anonymous(never)
    # Its own team is.
    _left(await _write(team, channel, **_by_name(channel, "dev-1")), "dev-1")
    assert await _stored(team) == stored


@pytest.mark.asyncio
async def test_an_outsider_cannot_tell_removed_from_never_there(team):
    dev = await admit_messaging_actor(team.env, alias="dev-1", team_id=TEAM)
    here = await _write_from_no_team(team, to_address="acme.com/dev-1")
    await _remove(team, dev)
    removed = await _write_from_no_team(team, to_address="acme.com/dev-1")
    never = await _write_from_no_team(team, to_address="acme.com/dev-9")
    assert here.status_code == removed.status_code == never.status_code == 404
    assert _anonymous(here) == _anonymous(removed) == _anonymous(never)


@pytest.mark.asyncio
async def test_an_ambiguous_name_costs_no_more_with_more_teams(team):
    """Two members of one name decide the answer. The client here keeps nothing,
    so each team that is asked is a request."""
    asked = []
    for count in (2, 5):
        for number in range(len(asked) and 2, count):
            namesake = f"team-{number}:acme.com"
            await register_messaging_team(team.env, team_id=namesake)
            await admit_messaging_actor(
                team.env, alias="coordinator", team_id=namesake, local=True
            )
        with record_registry_requests(team.env) as requests:
            answer = await _write(team, "mail", to_address="acme.com/coordinator")
        assert answer.status_code == 409, answer.text
        asked.append(sum(path.endswith("/revocations") for _, path in requests))
    # The sender's own team, and two that have the name.
    assert asked == [3, 3]


def _anonymous(response):
    """The answer without the name it was asked for and its own request's ID."""
    body = response.json()
    body.pop("correlation_id", None)
    return json.loads(
        json.dumps(body).replace("dev-1", "NAME").replace("dev-9", "NAME")
    )


@pytest.mark.asyncio
async def test_only_a_send_says_that_nothing_was_sent(team):
    """The registry cannot say whether the caller is a member. A question about
    an earlier message is not answered as if it were a send."""
    asked = "/v1/messaging/ingress-results/n/k?input_hash=h"
    with _registry_cannot_say(team):
        sent = await _write(team, "mail", **_by_name("mail", "alice"))
        unanswered = await team.env.client.get(
            asked, auth=messaging_actor_auth(team.alice)
        )
    assert sent.status_code == 503, sent.text
    assert sent.json()["reason"] == "recipient_registry_unavailable"
    assert "Nothing was sent" in sent.json()["detail"]
    assert unanswered.status_code == 503, unanswered.text
    assert "reason" not in unanswered.json(), unanswered.text
    assert "sent" not in unanswered.text, unanswered.text
