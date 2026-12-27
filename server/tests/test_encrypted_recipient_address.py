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
from awid.e2ee_keys import build_encryption_key_assertion
from messaging_actor_support import (
    admit_messaging_actor,
    admit_privacy_actor,
    privacy_actor,
    register_messaging_team,
)
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401

from aweb.application_state import application_registry_client
from aweb.e2ee_messages import encrypt_e2ee_message, generate_x25519_keypair

__all__ = ["privacy_app"]

LABEL = "example.test/dana"
MISMATCH = "encrypted envelope recipient address mismatch"


def _key(actor):
    return build_encryption_key_assertion(
        signing_key=actor.sk,
        identity_did=actor.did,
        identity_stable_id=actor.stable_id or None,
        encryption_public_key=generate_x25519_keypair()[1],
        custody="self",
        now=datetime.now(timezone.utc).replace(microsecond=0),
    )


async def _people(env, address, *, writer_is_a_key=False, reader_is_a_key=False):
    """Bob, who writes, and dana, a teammate whose address is ``address``.

    Either can be a member with a did:key alone, as an agent under a machine is.
    """
    await admit_privacy_actor(
        env,
        "bob",
        address="" if writer_is_a_key else "example.test/bob",
        local=writer_is_a_key,
    )
    # The fixture's third member stands for dana, under a new identity.
    await admit_privacy_actor(
        env,
        "carol",
        address=address,
        member_alias="dana",
        new_identity=True,
        local=reader_is_a_key,
    )
    return {name: _key(env.actors[name]) for name in ("bob", "carol")}


class Thread:
    """One thread of Bob's to dana, by mail or chat."""

    def __init__(self, env, keys, kind, select, others=()):
        self.env, self.keys, self.kind = env, keys, kind
        self.select, self.others = select, others
        self.id, self.sent = str(uuid4()), 0

    async def write(self, named, writer="bob"):
        """The next message, whose envelope names its reader's address as ``named``."""
        reader = "carol" if writer == "bob" else "bob"
        author, mail = self.env.actors[writer], self.kind == "mail"
        message_id = str(uuid4())
        created = datetime.now(timezone.utc).replace(microsecond=0)

        def party(name, address):
            actor = self.env.actors[name]
            return dict(
                did=actor.did,
                stable_id=actor.stable_id or None,
                address=address,
                encryption_key=self.keys[name],
            )

        envelope = encrypt_e2ee_message(
            kind=self.kind,
            sender={
                **party(writer, author.address),
                "team_id": TEAM,
                "signing_key": author.sk,
            },
            recipients=[
                party(reader, named),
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
                field = "to_address" if "/" in self.select else "to_alias"
                if self.select.startswith("did:"):
                    field = "to_did"
                payload[field] = self.select
        else:
            payload.update(
                from_did=author.did,
                timestamp=created.isoformat().replace("+00:00", "Z"),
            )
            path = f"/v1/chat/sessions/{self.id}/messages"
            if not self.sent:
                path = "/v1/chat/sessions"
                payload.update(session_id=self.id, message="")
                field = "to_addresses" if "/" in self.select else "to_aliases"
                if self.select.startswith("did:"):
                    field = "to_dids"
                payload[field] = [self.select, *self.others]
        response = await request_as(
            self.env, alias=writer, method="POST", path=path, payload=payload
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
    keys["alice"] = _key(env.actors["alice"])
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
    response = await thread.write("example.test/bob")
    assert response.status_code == 422, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("reader_is_a_key", [False, True], ids=["id", "key"])
@pytest.mark.parametrize("select", ["dana", LABEL], ids=["by-name", "by-label"])
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_an_address_that_is_not_theirs_is_refused(
    privacy_app, kind, select, reader_is_a_key
):
    """Their client shows the envelope's words as the "to" of a verified message."""
    env = privacy_app
    keys = await _people(env, "", reader_is_a_key=reader_is_a_key)
    others = ("example.test/bob", "example.test/nobody", "anything at all")

    async def refused(thread):
        for named in others:
            response = await thread.write(named)
            assert response.status_code == 422, (named, response.text)
            assert MISMATCH in response.text

    await refused(Thread(env, keys, kind, select))
    thread = Thread(env, keys, kind, select)
    assert (await thread.write("")).status_code == 200
    await refused(thread)
    assert (await thread.write("")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_sender_with_only_a_key_writes_again_and_again(privacy_app, kind):
    env = privacy_app
    thread = Thread(env, await _people(env, "", writer_is_a_key=True), kind, "dana")
    for number in range(1, 4):
        response = await thread.write("")
        assert response.status_code == 200, (number, response.text)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_the_person_without_an_address_answers_in_the_thread(privacy_app, kind):
    env = privacy_app
    thread = Thread(env, await _people(env, ""), kind, LABEL)
    for number, (writer, named) in enumerate(
        [("bob", ""), ("carol", "example.test/bob")] * 2, 1
    ):
        response = await thread.write(named, writer)
        assert response.status_code == 200, (number, writer, response.text)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_each_address_of_one_recipient_is_theirs(privacy_app, kind):
    """An identity can have an address in each of its teams."""
    env = privacy_app
    keys = await _people(env, LABEL)
    dana, second = env.actors["carol"], "second:second.test"
    other = "second.test/dana"
    controller = await env.registry.ensure_namespace(domain="second.test")
    await application_registry_client(env.app.state).register_address(
        "second.test", "dana", dana.stable_id, controller, current_did_key=dana.did
    )
    await register_messaging_team(env, team_id=second)
    await admit_messaging_actor(
        env,
        alias="dana",
        team_id=second,
        existing_identity=replace(dana.registered, address=other),
    )
    for first in ("", LABEL, other):
        thread = Thread(env, keys, kind, dana.did)
        for named in (first, other, LABEL, ""):
            response = await thread.write(named)
            assert response.status_code == 200, (first, named, response.text)
        response = await thread.write("example.test/bob")
        assert response.status_code == 422, response.text
