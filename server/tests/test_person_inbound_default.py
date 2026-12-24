"""A person's first connect takes mail from their teams and contacts only.

docs/mail-and-chat.md, "Who can write to a person". Real HTTP aweb and AWID,
PostgreSQL and Redis: the certificates are registered, the connect is signed,
and every send goes through the delivery policy. An agent's default is open.
"""

from __future__ import annotations

import json

import pytest
from nacl.signing import SigningKey

from awid.identity_observation import IdentityKind
from messaging_actor_support import (
    _certify_kind,
    add_messaging_contact,
    admit_messaging_actor,
    admit_privacy_actor,
    register_messaging_team,
    set_messaging_inbound_mode,
)
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_messages_http import _signed_team_headers

__all__ = ["privacy_app"]


async def _mode(env, actor) -> str:
    return await env.db.fetch_value(
        "SELECT inbound_mode FROM {{tables.agents}} WHERE agent_id=$1", actor.id
    )


async def _mail(env, sender, team, payload):
    body = json.dumps({**payload, "subject": "Hello", "body": "first contact"}).encode()
    return await env.client.post(
        "/v1/messages",
        content=body,
        headers={
            **_signed_team_headers(
                sender.sk, sender.did, team, sender.certificate, body
            ),
            "Content-Type": "application/json",
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [IdentityKind.HUMAN, IdentityKind.AGENT])
async def test_first_connect_default_and_who_reaches_the_address(privacy_app, kind):
    env = privacy_app
    person = kind is IdentityKind.HUMAN
    stranger_team = "outside:example.test"
    stranger = await admit_privacy_actor(
        env,
        "alice",
        team_id=stranger_team,
        address="example.test/alice",
        new_identity=True,
    )
    # A new identity under a new name: the fixture's own rows are not a first
    # connect.
    recipient = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        kind=kind,
        new_identity=True,
    )
    teammate = await admit_privacy_actor(env, "carol", address="example.test/carol")

    assert await _mode(env, recipient) == ("team_and_contacts" if person else "open")

    refused = await _mail(env, stranger, stranger_team, {"to_did": recipient.did})
    if person:
        assert refused.status_code == 403, refused.text
        assert "exact active contacts" in refused.text
        assert await env.db.fetch_value("SELECT COUNT(*) FROM {{tables.messages}}") == 0
    else:
        assert refused.status_code == 200, refused.text

    from_team = await _mail(env, teammate, TEAM, {"to_alias": "dana"})
    assert from_team.status_code == 200, from_team.text

    await add_messaging_contact(env, recipient.registered, address=stranger.address)
    from_contact = await _mail(env, stranger, stranger_team, {"to_did": recipient.did})
    assert from_contact.status_code == 200, from_contact.text


@pytest.mark.asyncio
@pytest.mark.parametrize("opened", [False, True])
async def test_a_later_team_keeps_what_the_person_chose(privacy_app, opened):
    """The mode is the identity's: a second membership never resets it."""
    env = privacy_app
    recipient = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        kind=IdentityKind.HUMAN,
        new_identity=True,
    )
    if opened:
        await set_messaging_inbound_mode(env, recipient.registered, "open")
    second = "second:example.test"
    await register_messaging_team(env, team_id=second)
    again = await admit_messaging_actor(
        env, alias="dana", team_id=second, existing_identity=recipient.registered
    )
    want = "open" if opened else "team_and_contacts"
    rows = await env.db.fetch_all(
        "SELECT inbound_mode FROM {{tables.agents}} WHERE did_aw=$1",
        recipient.stable_id,
    )
    assert again.agent_id != str(recipient.id)
    assert [row["inbound_mode"] for row in rows] == [want, want]


async def _connect_again(env, actor, team=TEAM):
    body = json.dumps({"agent_type": "agent"}).encode()
    response = await env.client.post(
        "/v1/connect",
        content=body,
        headers={
            **_signed_team_headers(actor.sk, actor.did, team, actor.certificate, body),
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("later", ["same-team", "second-team"])
@pytest.mark.parametrize("kind", [IdentityKind.HUMAN, IdentityKind.AGENT])
async def test_a_row_made_before_the_person_was_verified_does_not_stay_open(
    privacy_app, kind, later
):
    """A connect whose ID kind is not known makes an agent's row, open. The
    person did not choose that: their first connect verified as a person
    closes it, in the same team or in a later one. An agent's stays open."""
    env = privacy_app
    person = kind is IdentityKind.HUMAN
    stranger_team = "outside:example.test"
    stranger = await admit_privacy_actor(
        env,
        "alice",
        team_id=stranger_team,
        address="example.test/alice",
        new_identity=True,
    )
    recipient = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        new_identity=True,
    )
    assert await _mode(env, recipient) == "open"

    await _certify_kind(
        env, kind=kind, stable_id=recipient.stable_id, key=SigningKey(recipient.sk)
    )
    if later == "same-team":
        connected = await _connect_again(env, recipient)
        assert connected["agent_id"] == str(recipient.id)
    else:
        second = "second:example.test"
        await register_messaging_team(env, team_id=second)
        await admit_messaging_actor(
            env, alias="dana", team_id=second, existing_identity=recipient.registered
        )
    want = "team_and_contacts" if person else "open"
    rows = await env.db.fetch_all(
        "SELECT inbound_mode FROM {{tables.agents}} WHERE did_aw=$1",
        recipient.stable_id,
    )
    assert {row["inbound_mode"] for row in rows} == {want}

    sent = await _mail(env, stranger, stranger_team, {"to_did": recipient.did})
    assert sent.status_code == (403 if person else 200), sent.text


@pytest.mark.asyncio
async def test_a_stricter_mode_survives_the_first_verified_connect(privacy_app):
    env = privacy_app
    recipient = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        new_identity=True,
    )
    await set_messaging_inbound_mode(env, recipient.registered, "contacts_only")
    await _certify_kind(
        env,
        kind=IdentityKind.HUMAN,
        stable_id=recipient.stable_id,
        key=SigningKey(recipient.sk),
    )
    await _connect_again(env, recipient)
    assert await _mode(env, recipient) == "contacts_only"
