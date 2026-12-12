"""Recipient-owned verified-domain opt-in through native and federation mail."""

import json

import pytest

from chat_pair_support import route_pair as route_pair
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
    set_messaging_inbound_mode,
)
from test_dashboard_privacy import privacy_app as privacy_app
from test_messages_http import _federated_mail_payload, _registered_routing_pair


async def _request(env, actor, method, path, payload=None):
    raw = json.dumps(payload).encode() if payload is not None else b""
    return await env.client.request(
        method, path, content=raw, headers=messaging_actor_headers(actor, body=raw)
    )


async def _opt_in(env, recipient, domain):
    response = await _request(
        env, recipient, "POST", "/v1/contacts/domains", {"domain": domain}
    )
    assert response.status_code == 200, response.text
    assert response.json()["domain"] == domain


@pytest.mark.asyncio
async def test_verified_domain_contact_native(privacy_app):
    env = privacy_app
    await register_messaging_team(env, team_id="agents:sender.test")
    await register_messaging_team(env, team_id="agents:recipient.test")
    sender = await admit_messaging_actor(
        env, alias="first", address="sender.test/first", team_id="agents:sender.test"
    )
    recipient = await admit_messaging_actor(
        env,
        alias="recipient",
        address="recipient.test/recipient",
        team_id="agents:recipient.test",
    )
    await set_messaging_inbound_mode(env, recipient, "contacts_only")

    async def send(from_actor):
        return await _request(
            env,
            from_actor,
            "POST",
            "/v1/messages",
            {
                "to_did": recipient.did_key,
                "subject": "Domain contacts",
                "body": "Hello",
            },
        )

    refused = await send(sender)
    assert refused.status_code == 403, refused.text
    await _opt_in(env, recipient, "sender.test")

    allowed = await send(sender)
    assert allowed.status_code == 200, allowed.text
    second = await admit_messaging_actor(
        env, alias="second", address="sender.test/second", team_id=sender.team_id
    )
    allowed = await send(second)
    assert allowed.status_code == 200, allowed.text


@pytest.mark.asyncio
async def test_verified_domain_contact_federation(route_pair):
    world = await _registered_routing_pair(route_pair)
    sender, recipient = world.source.actor, world.target.actor
    await set_messaging_inbound_mode(world.target.env, recipient, "contacts_only")

    async def send():
        payload = _federated_mail_payload(
            sender_sk=sender.signing_key,
            sender_did_key=sender.did_key,
            sender_did_aw=sender.stable_id,
            sender_address=sender.address,
            sender_delivery_origin=world.source.node.origin,
            target_address=recipient.address,
            target_did_aw=recipient.stable_id,
            target_did_key=recipient.did_key,
            target_delivery_origin=world.target.node.origin,
        )
        return await world.target.env.client.post(
            "/v1/federation/messages", json=payload
        )

    refused = await send()
    assert refused.status_code == 403, refused.text
    await _opt_in(world.target.env, recipient, sender.address.split("/", 1)[0])
    allowed = await send()
    assert allowed.status_code == 200, allowed.text
