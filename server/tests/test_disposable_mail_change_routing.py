"""Routing controls for the opt-in disposable mail-change proof."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from awid.identity_observation import IdentityKind
from awid.did import did_key_from_signing_key
from awid.dns_verify import verify_domain
from awid.signing import sign_message
from awid.team_certificate import canonical_json_bytes

from aweb.application_state import application_registry_client
from aweb.messaging.mail_change_proof import channel_name
from chat_pair_support import route_pair
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
)
from test_messages_http import _registered_routing_pair

__all__ = ["route_pair"]


@asynccontextmanager
async def _changes(node, actor):
    async with node.client.stream(
        "GET",
        "/v1/messages/changes",
        headers=messaging_actor_headers(actor),
        params={
            "deadline": (datetime.now(timezone.utc) + timedelta(seconds=45)).isoformat()
        },
        timeout=None,
    ) as stream:
        assert stream.status_code == 200
        lines = stream.aiter_lines()

        async def event():
            event_type = ""
            async with asyncio.timeout(6):
                async for line in lines:
                    if line.startswith("event: "):
                        event_type = line[7:]
                    elif line.startswith("data: "):
                        return event_type, json.loads(line[6:])
            pytest.fail("SSE closed without the expected frame")

        assert await event() == ("ready", {})
        yield event


async def _mail(node, sender, recipient, subject):
    message, conversation = str(uuid4()), str(uuid4())
    timestamp = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    signed = canonical_json_bytes(
        {
            "type": "mail",
            "message_id": message,
            "conversation_id": conversation,
            "from": sender.address,
            "from_did": sender.did_key,
            "from_stable_id": sender.stable_id,
            "to": recipient.address,
            "to_did": recipient.did_key,
            "to_stable_id": recipient.stable_id,
            "subject": subject,
            "body": "disposable proof",
            "timestamp": timestamp,
        }
    ).decode()
    payload = {
        "to_address": recipient.address,
        "subject": subject,
        "body": "disposable proof",
        "conversation_id": conversation,
        "message_id": message,
        "timestamp": timestamp,
        "from_did": sender.did_key,
        "signature": sign_message(sender.signing_key, signed.encode()),
        "signed_payload": signed,
    }
    body = json.dumps(payload).encode()
    response = await node.client.post(
        "/v1/messages", content=body, headers=messaging_actor_headers(sender, body=body)
    )
    assert response.status_code == 200, response.text
    assert response.json()["message_id"] == message
    return {"message_id": message, "conversation_id": conversation}, payload


async def _stored(node, receipt):
    return await node.db.fetch_one(
        """
        SELECT team_id, from_agent_id, to_agent_id, signed_payload, signature
        FROM {{tables.messages}} WHERE message_id = $1
        """,
        UUID(receipt["message_id"]),
    )


async def _read(node, actor, receipt, payload):
    response = await node.client.get(
        f"/v1/messages/conversations/{receipt['conversation_id']}",
        headers=messaging_actor_headers(actor),
    )
    assert response.status_code == 200, response.text
    [mail] = response.json()["messages"]
    assert mail["message_id"] == receipt["message_id"]
    assert mail["signed_payload"] == payload["signed_payload"]
    assert mail["signature"] == payload["signature"]
    assert mail["verification_status"] == "verified"


@pytest.mark.asyncio
async def test_disposable_selected_team_federated_and_cross_team_local(
    route_pair, monkeypatch
):
    monkeypatch.setenv("AWEB_DISPOSABLE_MAIL_CHANGES", "1")
    world = await _registered_routing_pair(route_pair)
    source, target = world.source, world.target

    def publish_namespace(node):
        original = node.registry.ensure_namespace

        async def ensure_namespace(*, domain, controller=None):
            key = await original(domain=domain, controller=controller)
            did = did_key_from_signing_key(key)
            if domain.startswith("messaging-kind-"):
                route_pair.dns.records[(f"_awid.{domain}", "TXT")] = [
                    f'"awid=v1;controller={did};registry={node.registry_origin}"'
                ]
            return key

        async def local_id_authority(domain):
            if domain.startswith("messaging-kind-"):
                return await node.registry.namespace_authority(domain)
            return await verify_domain(domain)

        native_registry = application_registry_client(node.server.app.state)
        object.__setattr__(native_registry, "_domain_verifier", local_id_authority)
        monkeypatch.setattr(node.registry, "ensure_namespace", ensure_namespace)

    publish_namespace(source.node)
    publish_namespace(target.node)

    async def person(side, name, team_id=None):
        domain = side.actor.address.split("/")[0]
        return await admit_messaging_actor(
            side.env,
            alias=name,
            team_id=team_id or side.actor.team_id,
            address=f"{domain}/{name}",
            kind=IdentityKind.HUMAN,
        )

    alice = await person(source, "person-alice")
    bob = await person(target, "person-bob")
    async with (
        _changes(source.node, alice) as posted,
        _changes(target.node, bob) as received,
    ):
        receipt, payload = await _mail(
            source.node, alice, bob, "federated selected teams"
        )
        assert await posted() == ("mail_change", receipt)
        assert await received() == ("mail_change", receipt)
    sent_copy, received_copy = (
        await _stored(source.node, receipt),
        await _stored(target.node, receipt),
    )
    assert (
        sent_copy["team_id"],
        sent_copy["from_agent_id"],
        sent_copy["to_agent_id"],
    ) == (alice.team_id, UUID(alice.agent_id), None)
    assert (
        received_copy["team_id"],
        received_copy["from_agent_id"],
        received_copy["to_agent_id"],
    ) == (bob.team_id, None, UUID(bob.agent_id))
    await _read(source.node, alice, receipt, payload)
    await _read(target.node, bob, receipt, payload)

    # Bob can join another team on the same service. That authority must
    # not acquire notifications from his earlier, exact selected-team copy.
    other_team = "second:" + bob.team_id.split(":", 1)[1]
    await register_messaging_team(target.env, team_id=other_team)
    other_bob = await admit_messaging_actor(
        target.env,
        alias=bob.address.split("/")[1],
        team_id=other_team,
        existing_identity=bob,
    )
    carol = await person(target, "person-carol", other_team)
    recipient = await person(target, "person-dana")
    async with (
        _changes(target.node, recipient) as local_recipient,
        _changes(target.node, carol) as local_sender,
        _changes(target.node, other_bob) as wrong_team,
    ):
        await target.node.db.execute(
            "SELECT pg_notify($1, $2)",
            channel_name(other_team, bob.stable_id),
            receipt["message_id"],
        )
        # An ambiguous old row has no local attribution to the alternate
        # membership, even in a private conversation the person can read.
        local, payload = await _mail(target.node, carol, recipient, "cross-team local")
        assert await local_sender() == ("mail_change", local)
        copy = await _stored(target.node, local)
        assert (copy["team_id"], copy["from_agent_id"], copy["to_agent_id"]) == (
            other_team,
            UUID(carol.agent_id),
            None,
        )
        # The actual local cross-team address route creates an identity-only
        # recipient copy. Even if an internal producer repeats the ID on her
        # channel, it cannot choose one of her memberships for this row.
        await target.node.db.execute(
            "SELECT pg_notify($1, $2)",
            channel_name(recipient.team_id, recipient.stable_id),
            local["message_id"],
        )
        recipient_barrier, _ = await _mail(
            target.node, recipient, carol, "recipient's own selected-team barrier"
        )
        assert await local_recipient() == ("mail_change", recipient_barrier)
        alternate, _ = await _mail(
            target.node, other_bob, carol, "alternate member's own positive barrier"
        )
        assert await wrong_team() == ("mail_change", alternate)
    await _read(target.node, carol, local, payload)
    await _read(target.node, recipient, local, payload)
