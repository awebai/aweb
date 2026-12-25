"""An encrypted message holds its recipient by ID and key.

The envelope must name an address only when it is the one the registry gives
that recipient now. A teammate without a registered address is reached as
``<team's domain>/<name>`` and stored under it: a label, which binds nothing
(docs/e2e-messaging-contract.md).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from messaging_actor_support import (
    admit_messaging_actor,
    admit_privacy_actor,
    privacy_actor,
)
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_encrypted_sender_address import _publish_encryption_key

from aweb.application_state import application_registry_client
from aweb.e2ee_messages import encrypt_e2ee_message

__all__ = ["privacy_app"]

LABEL = "example.test/dana"
MISMATCH = "encrypted envelope recipient address mismatch"


async def _people(env, address):
    """Bob, who writes, and dana, a teammate whose address is ``address``."""
    await admit_privacy_actor(env, "bob", address="example.test/bob")
    # The fixture's third member stands for dana, under a new identity.
    await admit_privacy_actor(
        env, "carol", address=address, member_alias="dana", new_identity=True
    )
    return {
        name: await _publish_encryption_key(env, env.actors[name])
        for name in ("bob", "carol")
    }


class Thread:
    """One thread of Bob's to dana, by mail or chat."""

    def __init__(self, env, keys, kind, select, others=()):
        self.env, self.keys, self.kind = env, keys, kind
        self.select, self.others = select, others
        self.id, self.sent = str(uuid4()), 0

    async def write(self, named):
        """Bob's next message, whose envelope names dana's address as ``named``."""
        bob, mail = self.env.actors["bob"], self.kind == "mail"
        message_id = str(uuid4())
        created = datetime.now(timezone.utc).replace(microsecond=0)

        def party(name, address):
            actor = self.env.actors[name]
            return dict(
                did=actor.did,
                stable_id=actor.stable_id,
                address=address,
                encryption_key=self.keys[name],
            )

        envelope = encrypt_e2ee_message(
            kind=self.kind,
            sender={
                **party("bob", bob.address),
                "team_id": TEAM,
                "signing_key": bob.sk,
            },
            recipients=[
                party("carol", named),
                *(party(name, self.env.actors[name].address) for name in self.others),
            ],
            body="sealed",
            subject="Plan" if mail else "",
            message_id=message_id,
            conversation_id=self.id,
            created_at=created,
        )
        payload = dict(
            message_id=message_id,
            content_mode="encrypted_v2",
            message_version=2,
            encrypted_envelope=envelope,
        )
        if mail:
            path = "/v1/messages"
            payload["conversation_id"] = self.id
            if not self.sent:
                payload["to_address" if "/" in self.select else "to_alias"] = (
                    self.select
                )
        else:
            payload.update(
                from_did=bob.did, timestamp=created.isoformat().replace("+00:00", "Z")
            )
            path = f"/v1/chat/sessions/{self.id}/messages"
            if not self.sent:
                path = "/v1/chat/sessions"
                payload.update(session_id=self.id, message="")
                field = "to_addresses" if "/" in self.select else "to_aliases"
                payload[field] = [self.select, *self.others]
        response = await request_as(
            self.env, alias="bob", method="POST", path=path, payload=payload
        )
        self.sent += response.status_code == 200
        return response

    async def stored_address(self):
        table, key = (
            ("conversation_participants", "conversation_id")
            if self.kind == "mail"
            else ("chat_participants", "session_id")
        )
        return await self.env.db.fetch_value(
            f"SELECT address FROM {{{{tables.{table}}}}} WHERE {key} = $1::uuid AND did = $2",
            self.id,
            self.env.actors["carol"].stable_id,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("named", ["", LABEL], ids=["names-none", "names-the-label"])
@pytest.mark.parametrize("select", ["dana", LABEL], ids=["by-name", "by-label"])
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_teammate_without_an_address_is_written_to_again_and_again(
    privacy_app, kind, select, named
):
    env = privacy_app
    thread = Thread(env, await _people(env, ""), kind, select)
    for number in range(1, 5):
        response = await thread.write(named)
        assert response.status_code == 200, (number, response.text)
    # What the thread keeps for dana is the label, where it keeps anything.
    assert await thread.stored_address() == (
        None if (kind, select) == ("chat", "dana") else LABEL
    )


@pytest.mark.asyncio
async def test_a_chat_of_three_goes_on_with_a_teammate_without_an_address(privacy_app):
    env = privacy_app
    keys = await _people(env, "")
    await admit_privacy_actor(env, "alice", address="example.test/alice")
    keys["alice"] = await _publish_encryption_key(env, env.actors["alice"])
    thread = Thread(env, keys, "chat", "dana", others=("alice",))
    for number in range(1, 4):
        response = await thread.write("")
        assert response.status_code == 200, (number, response.text)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_registered_address_is_still_asked_for(privacy_app, kind):
    env = privacy_app
    keys = await _people(env, LABEL)

    async def refused(thread, named):
        response = await thread.write(named)
        assert response.status_code == 422, response.text
        assert MISMATCH in response.text

    another = "example.test/bob"
    for named in ("", another):
        await refused(Thread(env, keys, kind, LABEL), named)
    thread = Thread(env, keys, kind, LABEL)
    for _ in range(3):
        response = await thread.write(LABEL)
        assert response.status_code == 200, response.text
        for named in ("", another):
            await refused(thread, named)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_thread_goes_on_when_the_recipients_address_changes(privacy_app, kind):
    env = privacy_app
    thread = Thread(env, await _people(env, LABEL), kind, LABEL)
    assert (await thread.write(LABEL)).status_code == 200

    dana, moved = env.actors["carol"], "example.test/dana-two"
    domain, name = moved.split("/", 1)
    controller = await env.registry.ensure_namespace(domain=domain)
    await application_registry_client(env.app.state).register_address(
        domain, name, dana.stable_id, controller, current_did_key=dana.did
    )
    team_name, team_domain = TEAM.split(":", 1)
    registry = application_registry_client(env.app.state)
    (certificate,) = [
        held.certificate_id
        for held in await registry.list_team_certificates(
            team_domain, team_name, active_only=True
        )
        if held.member_did_key == dana.did
    ]
    await registry.revoke_team_certificate(
        team_domain,
        team_name,
        team_controller_signing_key=env.team_sk,
        certificate_id=certificate,
    )
    env.actors["carol"] = privacy_actor(
        await admit_messaging_actor(
            env,
            alias="dana",
            team_id=TEAM,
            existing_identity=replace(dana.registered, address=moved),
        )
    )
    assert await thread.stored_address() == LABEL
    for named in ("", LABEL, moved):
        response = await thread.write(named)
        assert response.status_code == 200, (named, response.text)
