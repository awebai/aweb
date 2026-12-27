"""Recipient-owned verified-domain opt-in through native and federation mail."""

import base64
import json
from uuid import uuid4

import pytest

from awid.did import did_key_from_signing_key
from awid.external_http import PinnedRegistryHTTP
from awid.federation_errors import FederationAuthorityError
from nacl.signing import SigningKey

from aweb.messaging.contacts import add_contact
from chat_pair_support import route_pair as route_pair
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_auth,
    register_messaging_team,
    set_messaging_inbound_mode,
)
from test_messages_http import _federated_mail_payload, _registered_routing_pair

__all__ = ["route_pair"]


async def _request(env, actor, method, path, payload=None):
    raw = json.dumps(payload).encode() if payload is not None else b""
    return await env.client.request(
        method,
        path,
        content=raw,
        auth=messaging_actor_auth(actor),
        headers={"Content-Type": "application/json"},
    )


async def _opt_in(env, recipient, domain):
    response = await _request(
        env, recipient, "POST", "/v1/contacts/domains", {"domain": domain}
    )
    assert response.status_code == 200, response.text
    assert response.json()["domain"] == domain


async def _assert_verified_delivery(env, recipient, sender, response):
    assert response.status_code == 200, response.text
    inbox = await _request(env, recipient, "GET", "/v1/messages/inbox")
    assert inbox.status_code == 200, inbox.text
    message_id = response.json()["message_id"]
    message = next(
        item for item in inbox.json()["messages"] if item["message_id"] == message_id
    )
    assert message["verification_status"] == "verified"
    assert message["from_address"] == sender.address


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


async def _replace_domain_controller(pair, side, domain):
    new_key = bytes(SigningKey.generate())
    _publish_dns(pair, side, domain, new_key)
    side.env.registry._namespace_keys[domain] = new_key
    await side.node.registry_client.rotate_namespace_controller(
        domain, did_key_from_signing_key(new_key), new_key
    )
    return new_key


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

    replacement_key = await _replace_domain_controller(
        route_pair, world.target, "sender.test"
    )
    # Let the disposable authority buckets refill before the next operator
    # action. The product allows a burst of five at one token per two seconds.
    await world.target.node.db.fetch_value(
        """
        SELECT pg_sleep(GREATEST(0, MAX(
            2 * (5 - tokens) - EXTRACT(EPOCH FROM (clock_timestamp() - refilled_at))
        )))
        FROM {{tables.federation_authority_token_buckets}}
        """
    )
    allowed = await send(second)
    await _assert_verified_delivery(env, recipient, second, allowed)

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
async def test_verified_domain_contact_federation(route_pair, monkeypatch):
    world = await _registered_routing_pair(route_pair)
    sender, recipient = world.source.actor, world.target.actor
    await set_messaging_inbound_mode(world.target.env, recipient, "contacts_only")

    async def send(sender):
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

    refused = await send(sender)
    assert refused.status_code == 403, refused.text
    await _opt_in(world.target.env, recipient, sender.address.split("/", 1)[0])
    allowed = await send(sender)
    assert allowed.status_code == 200, allowed.text

    domain, name = sender.address.split("/", 1)
    replacement_key = await _replace_domain_controller(route_pair, world.source, domain)
    registry = world.source.node.registry_client
    await registry.revoke_team_certificate(
        domain,
        "members",
        team_controller_signing_key=world.source.env.team_sk,
        certificate_id=json.loads(base64.b64decode(sender.certificate))[
            "certificate_id"
        ],
    )
    await registry.delete_address(domain, name, replacement_key)
    stale = await send(sender)
    assert stale.status_code == 403, stale.text

    successor = await admit_messaging_actor(
        world.source.env,
        alias="successor",
        address=f"{domain}/successor",
        team_id=sender.team_id,
    )
    allowed = await send(successor)
    await _assert_verified_delivery(world.target.env, recipient, successor, allowed)
    exact = await _request(world.target.env, recipient, "GET", "/v1/contacts")
    assert exact.status_code == 200, exact.text
    assert all(
        row.get("contact_address") != successor.address
        for row in exact.json()["contacts"]
    )

    async def unavailable_status(_client, _domain):
        raise FederationAuthorityError("sender_registry_unavailable")

    with monkeypatch.context() as unavailable:
        unavailable.setattr(
            PinnedRegistryHTTP, "read_namespace_status", unavailable_status
        )
        refused = await send(successor)
        assert refused.status_code == 403, refused.text

    removed = await _request(
        world.target.env, recipient, "DELETE", f"/v1/contacts/domains/{domain}"
    )
    assert removed.json() == {"deleted": True}
    refused = await send(successor)
    assert refused.status_code == 403, refused.text


@pytest.mark.asyncio
async def test_federated_domain_consent_reuses_sender_authority(
    route_pair, monkeypatch
):
    world = await _registered_routing_pair(route_pair)
    sender, recipient = world.source.actor, world.target.actor
    env = world.target.env
    domain = sender.address.split("/", 1)[0]
    await set_messaging_inbound_mode(env, recipient, "contacts_only")
    await _opt_in(env, recipient, domain)
    activation = world.target.node.server.app.state.federation_authority
    discoveries = []
    reads = []
    epoch_reads = []
    read_epoch = PinnedRegistryHTTP.read_namespace_status
    discover = activation._discover_registry_authority
    read = activation.resolver._fetch_evidence

    async def observed_discovery(name):
        discoveries.append(name)
        return await discover(name)

    async def observed_read(address, **kwargs):
        reads.append(address)
        return await read(address, **kwargs)

    async def observed_epochs(client, name):
        epoch_reads.append(name)
        return await read_epoch(client, name)

    monkeypatch.setattr(activation, "_discover_registry_authority", observed_discovery)
    monkeypatch.setattr(activation.resolver, "_fetch_evidence", observed_read)
    monkeypatch.setattr(PinnedRegistryHTTP, "read_namespace_status", observed_epochs)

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
        return await env.client.post("/v1/federation/messages", json=payload)

    first = await send()
    assert first.status_code == 200, first.text
    assert discoveries.count(domain) == 1
    assert reads == [sender.address]
    assert epoch_reads == [domain]
    repeated = await send()
    assert repeated.status_code == 200, repeated.text
    assert discoveries.count(domain) == 1
    assert reads == [sender.address]

    assert epoch_reads == [domain, domain]

    # The reusable sender cohort remains valid while new domain work cannot
    # acquire a permit. The policy must not retry via an uncoordinated reader.
    permits = uuid4()
    await activation.work.acquire_permits(
        owner_id=permits,
        scopes=(("domain", domain, 2), ("domain", domain, 2)),
        ttl_seconds=10,
    )
    try:
        refused = await send()
        assert refused.status_code == 403, refused.text
        assert reads == [sender.address]
        opts = await _request(
            env, recipient, "POST", "/v1/contacts/domains", {"domain": domain}
        )
        assert opts.status_code == 503, opts.text
        assert epoch_reads == [domain, domain]
    finally:
        await activation.work.release_permits(owner_id=permits)
    exact = await _request(env, recipient, "GET", "/v1/contacts")
    assert exact.status_code == 200, exact.text
    assert all(
        row.get("contact_address") != sender.address for row in exact.json()["contacts"]
    )


@pytest.mark.asyncio
async def test_native_domain_consent_refuses_without_work_permit(route_pair):
    world = await _registered_routing_pair(route_pair)
    recipient, env = world.target.actor, world.target.env
    domain = "sender.test"
    await _offer_namespace(route_pair, world.target, domain)
    await register_messaging_team(env, team_id=f"agents:{domain}")
    sender = await admit_messaging_actor(
        env, alias="first", address=f"{domain}/first", team_id=f"agents:{domain}"
    )
    await set_messaging_inbound_mode(env, recipient, "contacts_only")
    await _opt_in(env, recipient, domain)
    permits = uuid4()
    work = world.target.node.server.app.state.federation_authority.work
    await work.acquire_permits(
        owner_id=permits,
        scopes=(("domain", domain, 2), ("domain", domain, 2)),
        ttl_seconds=10,
    )
    try:
        response = await _request(
            env, sender, "POST", "/v1/messages", _actor_mail(sender, recipient)
        )
        assert response.status_code == 403, response.text
    finally:
        await work.release_permits(owner_id=permits)
