"""Recipient-owned verified-domain opt-in through native and federation mail."""

import base64
import json

import pytest

from awid.did import did_key_from_signing_key
from nacl.signing import SigningKey

from aweb.messaging.contacts import add_contact
from chat_pair_support import route_pair as route_pair
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
    set_messaging_inbound_mode,
)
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


def _actor_mail(sender, recipient):
    signed = _federated_mail_payload(
        sender_sk=sender.signing_key,
        sender_did_key=sender.did_key,
        sender_did_aw=sender.stable_id,
        sender_address=sender.address,
        target_address=recipient.address,
        target_did_aw=recipient.stable_id,
        target_did_key=recipient.did_key,
    )
    body = signed["envelope"]
    payload = {
        key: body[key]
        for key in (
            "subject",
            "body",
            "message_id",
            "conversation_id",
            "timestamp",
            "signed_payload",
        )
    }
    return {
        **payload,
        "from_did": sender.did_key,
        "to_did": recipient.did_key,
        "signature": signed["signature"],
    }


async def _offer_namespace(pair, side, domain):
    controller = await side.env.registry.ensure_namespace(domain=domain)
    _publish_dns(pair, side, domain, controller)
    return controller


def _publish_dns(pair, side, domain, controller):
    pair.dns.records[(f"_awid.{domain}", "TXT")] = [
        f'"awid=v1;controller={did_key_from_signing_key(controller)};registry={side.node.registry_origin}"'
    ]


@pytest.mark.asyncio
async def test_verified_domain_contact_native(route_pair):
    world = await _registered_routing_pair(route_pair)
    env, recipient = world.target.env, world.target.actor
    original_controller = await _offer_namespace(
        route_pair, world.target, "sender.test"
    )
    await register_messaging_team(env, team_id="agents:sender.test")
    sender = await admit_messaging_actor(
        env, alias="first", address="sender.test/first", team_id="agents:sender.test"
    )
    await set_messaging_inbound_mode(env, recipient, "contacts_only")

    async def send(from_actor):
        return await _request(
            env, from_actor, "POST", "/v1/messages", _actor_mail(from_actor, recipient)
        )

    refused = await send(sender)
    assert refused.status_code == 403, refused.text
    await _opt_in(env, recipient, "sender.test")
    listed = await _request(env, recipient, "GET", "/v1/contacts/domains")
    assert listed.json() == {"domains": ["sender.test"]}
    foreign = await _request(env, sender, "GET", "/v1/contacts/domains")
    assert foreign.json() == {"domains": []}

    allowed = await send(sender)
    assert allowed.status_code == 200, allowed.text
    second = await admit_messaging_actor(
        env, alias="second", address="sender.test/second", team_id=sender.team_id
    )
    allowed = await send(second)
    assert allowed.status_code == 200, allowed.text

    # A previously accepted exact binding for this address reserves that
    # decision for its owner, even though the current sender is in the domain.
    stale_exact = await add_contact(
        world.target.node.server.db,
        owner_did=recipient.stable_id,
        contact_address=second.address,
        contact_did_aw=sender.stable_id,
        binding_controller_did=did_key_from_signing_key(original_controller),
        label="Prior confirmed identity",
    )
    refused = await send(second)
    assert refused.status_code == 403, refused.text
    deleted = await _request(
        env, recipient, "DELETE", f"/v1/contacts/{stale_exact['contact_id']}"
    )
    assert deleted.json() == {"deleted": True}

    registry = world.target.node.registry_client
    rotated = SigningKey.generate()
    rotated_key = bytes(rotated)
    _publish_dns(route_pair, world.target, "sender.test", rotated_key)
    unchanged = await send(second)
    assert unchanged.status_code == 403, unchanged.text
    env.registry._namespace_keys["sender.test"] = rotated_key
    await registry.rotate_namespace_with_previous_key(
        "sender.test",
        from_seq=1,
        previous_did_key=did_key_from_signing_key(original_controller),
        new_did_key=did_key_from_signing_key(rotated_key),
        previous_signer=lambda data: (
            did_key_from_signing_key(original_controller),
            SigningKey(original_controller).sign(data).signature,
        ),
        new_signer=lambda data: (
            did_key_from_signing_key(rotated_key),
            rotated.sign(data).signature,
        ),
    )
    allowed = await send(second)
    assert allowed.status_code == 200, allowed.text

    replacement_key = bytes(SigningKey.generate())
    _publish_dns(route_pair, world.target, "sender.test", replacement_key)
    env.registry._namespace_keys["sender.test"] = replacement_key
    await registry.rotate_namespace_controller(
        "sender.test", did_key_from_signing_key(replacement_key), replacement_key
    )
    refused = await send(second)
    assert refused.status_code == 403, refused.text
    await _opt_in(env, recipient, "sender.test")
    allowed = await send(second)
    assert allowed.status_code == 200, allowed.text

    unsigned = await _request(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_did": recipient.did_key, "subject": "Domain contacts", "body": "Hello"},
    )
    assert unsigned.status_code == 403, unsigned.text
    for index, domain in enumerate(("sub.sender.test", "notsender.test")):
        await _offer_namespace(route_pair, world.target, domain)
        outsider = await admit_messaging_actor(
            env,
            alias=f"outsider-{index}",
            address=f"{domain}/outsider",
            team_id=sender.team_id,
        )
        refused = await send(outsider)
        assert refused.status_code == 403, refused.text

    local = await admit_messaging_actor(
        env, alias="local-sender", team_id=sender.team_id, local=True
    )
    refused = await send(local)
    assert refused.status_code == 403, refused.text

    await registry.revoke_team_certificate(
        "sender.test",
        "agents",
        team_controller_signing_key=env.team_sk,
        certificate_id=json.loads(base64.b64decode(sender.certificate))[
            "certificate_id"
        ],
    )
    await registry.delete_address("sender.test", "first", replacement_key)
    revoked = await send(sender)
    assert revoked.status_code in (401, 403), revoked.text

    foreign_remove = await _request(
        env, sender, "DELETE", "/v1/contacts/domains/sender.test"
    )
    assert foreign_remove.status_code == 404, foreign_remove.text
    removed = await _request(
        env, recipient, "DELETE", "/v1/contacts/domains/sender.test"
    )
    assert removed.json() == {"deleted": True}
    refused = await send(second)
    assert refused.status_code == 403, refused.text
    await add_contact(
        world.target.node.server.db,
        owner_did=recipient.stable_id,
        contact_address=second.address,
        contact_did_aw=second.stable_id,
        binding_controller_did=did_key_from_signing_key(replacement_key),
        label="Explicit contact",
    )
    accepted = await send(second)
    assert accepted.status_code == 200, accepted.text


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

    domain = sender.address.split("/", 1)[0]
    removed = await _request(
        world.target.env, recipient, "DELETE", f"/v1/contacts/domains/{domain}"
    )
    assert removed.json() == {"deleted": True}
    refused = await send()
    assert refused.status_code == 403, refused.text
