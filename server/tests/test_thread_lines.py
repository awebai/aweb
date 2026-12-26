"""Typed thread lines: the service's quiet rule, counts, last line and pointers."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from nacl.signing import SigningKey

from awid.signing import canonical_json_bytes, sign_message
from aweb.db import TransactionInfra
from aweb.identity_auth_deps import MessagingAuth
from aweb.messaging.conversations import ConversationParticipant, create_conversation
from aweb.messaging.kinds import MessagePriority
from aweb.messaging.mail_storage import (
    MailAttestation,
    MailRecipient,
    MailSender,
    MailStorageInput,
    PlaintextMailContent,
    store_mail,
)
from aweb.messaging.thread_lines import thread_line_key
from aweb.routes.conversations import list_conversations_for_auth
from aweb_naapp_testing import Member
from aweb_naapp_testing.human_members import HumanNamespace
from test_dashboard_privacy import TEAM, privacy_app

__all__ = ["privacy_app"]

_VECTOR = (
    Path(__file__).resolve().parents[2] / "docs" / "vectors" / "thread-line-v1.json"
)
OTHER = "0d3f6c1e-8a57-4b0e-9a36-5f2f1f0c7b12"


def test_service_reads_the_public_vector():
    """The service records the key the vector names, from the field alone."""
    vector = json.loads(_VECTOR.read_text())
    assert vector["messages"]
    for mail in vector["messages"]:
        fields = json.loads(mail["signed_payload"])
        assert thread_line_key(fields) == mail["server_key"], mail["name"]


class _Who:
    """A participant: its stored ID, its signing key and the key's did:key."""

    def __init__(self, did, key, signer_did, auth=None):
        self.did, self.key, self.signer_did, self.auth = did, key, signer_did, auth


async def _person(env, alias):
    member = Member(
        team_id=TEAM,
        team_key=SigningKey(bytes(env.team_sk)),
        certificate_id=str(uuid4()),
        alias=alias,
    )
    registered = await HumanNamespace(
        registry=env.registry,
        client=env.app.state.awid_registry_client,
        controller_seed=bytes(env.namespace_sk),
        controller_did=env.namespace_did,
        domain="example.test",
        authority=env.registry.namespace_authority,
    ).register(member)
    body = json.dumps({"agent_type": "human"}).encode()
    response = await env.client.post(
        "/v1/connect",
        content=body,
        headers={
            **member.headers(
                aud=str(env.client.base_url).rstrip("/"),
                method="POST",
                path="/v1/connect",
                body=body,
            ),
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200, response.text
    return _Who(
        registered.principal,
        member.member_key,
        member.did_key,
        MessagingAuth(
            did_key=member.did_key, did_aw=registered.principal, address=None
        ),
    )


def _agent(env, alias):
    actor = env.actors[alias]
    return _Who(
        actor.did,
        actor.sk,
        actor.did,
        MessagingAuth(did_key=actor.did, did_aw=None, address=None),
    )


class _Thread:
    def __init__(self, env, *parties):
        self.db = TransactionInfra(None, env.db)
        self.env, self.parties, self.ids = env, parties, {}

    async def open(self):
        first, *rest = self.parties
        created = await create_conversation(
            self.db,
            conversation_type="mail",
            created_by_did=first.did,
            initiator=ConversationParticipant(
                did=first.did, alias="a", transport_hint="local"
            ),
            recipients=[
                ConversationParticipant(
                    did=p.did, alias=f"p{i}", transport_hint="local"
                )
                for i, p in enumerate(rest)
            ],
        )
        self.id = UUID(created["conversation_id"])
        return self

    async def mail(self, name, sender, recipient, body, line=None, *, signer=None):
        message_id = uuid4()
        fields = {
            "type": "mail",
            "message_id": str(message_id),
            "conversation_id": str(self.id),
            "from": "",
            "from_did": sender.signer_did,
            "from_stable_id": sender.did if sender.did.startswith("did:aw:") else "",
            "to": "",
            "to_did": "",
            "to_stable_id": recipient.did
            if recipient.did.startswith("did:aw:")
            else "",
            "subject": "Login page",
            "body": body,
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        fields = {k: v for k, v in fields.items() if v != "" or k in ("from", "to")}
        if line is not None:
            fields["thread_line"] = line
        raw = canonical_json_bytes(fields)
        await store_mail(
            self.db,
            message=MailStorageInput(
                sender=MailSender(did=sender.did, alias="sender"),
                recipient=MailRecipient(did=recipient.did, alias="recipient"),
                content=PlaintextMailContent(subject="Login page", body=body),
                attestation=MailAttestation(
                    signature=sign_message((signer or sender.key), raw),
                    signed_payload=raw.decode(),
                ),
                priority=MessagePriority.NORMAL,
                message_id=message_id,
                conversation_id=self.id,
            ),
        )
        self.ids[name] = message_id
        return await self.env.db.fetch_value(
            "SELECT thread_line_key FROM {{tables.messages}} WHERE message_id = $1",
            message_id,
        )

    async def summary(self, viewer):
        return await self.env.db.fetch_one(
            """SELECT unread_count, last_message_id FROM {{tables.conversation_participants}}
               WHERE conversation_id = $1 AND did = $2""",
            self.id,
            viewer.did,
        )

    async def item(self, viewer):
        page = await list_conversations_for_auth(
            self.db, viewer.auth, conversation_type="mail", state_evidence=True
        )
        assert page.quiet_lines_excluded is True
        (item,) = [c for c in page.conversations if c.conversation_id == str(self.id)]
        return item


STATE = {"key": "state", "value": "working"}


@pytest.mark.asyncio
async def test_the_agents_line_to_its_person_is_quiet(privacy_app):
    env = privacy_app
    agent, person = _agent(env, "alice"), await _person(env, "line-person")
    thread = await _Thread(env, agent, person).open()
    assert await thread.mail("hello", agent, person, "Hello") is None
    before = await thread.summary(person)
    assert before["unread_count"] == 1
    assert await thread.mail("state", agent, person, "state: working", STATE) == "state"
    after = await thread.summary(person)
    assert (after["unread_count"], after["last_message_id"]) == (
        1,
        thread.ids["hello"],
    )
    unread = await env.db.fetch_value(
        "SELECT unread_count FROM {{tables.mail_unread_totals}} WHERE did = $1",
        person.did,
    )
    assert unread == 1
    item = await thread.item(person)
    assert (item.unread_count, item.last_message_preview) == (1, "Hello")
    assert [m.message_id for m in item.thread_lines] == [str(thread.ids["state"])]


@pytest.mark.asyncio
async def test_who_may_be_quiet(privacy_app):
    env = privacy_app
    agent, person = _agent(env, "alice"), await _person(env, "rule-person")
    other_agent = _agent(env, "bob")
    title = {"key": "title", "value": "Phone login"}
    thread = await _Thread(env, agent, person).open()
    await thread.mail("hello", agent, person, "Hello")
    # The person's rename is quiet; any other line of the person is mail.
    assert (
        await thread.mail("rename", person, agent, "title: Phone login", title)
        == "title"
    )
    assert await thread.mail("state", person, agent, "state: working", STATE) is None
    # A line whose signature is not its sender's is mail.
    forged = await thread.mail(
        "forged", agent, person, "state: working", STATE, signer=SigningKey.generate()
    )
    assert forged is None
    # A key the service does not know, or a line that says more than its
    # grammar, is mail.
    assert (
        await thread.mail(
            "mood", agent, person, "mood: good", {"key": "mood", "value": "good"}
        )
        is None
    )
    extra = {"key": "state", "value": "working", "on": f"thread:{OTHER}"}
    assert await thread.mail("extra", agent, person, "state: working", extra) is None
    assert (await thread.summary(person))["unread_count"] == 4
    assert (await thread.summary(agent))["unread_count"] == 1

    # Between two agents every line is mail.
    agents = await _Thread(env, agent, other_agent).open()
    assert (
        await agents.mail("state", agent, other_agent, "state: working", STATE) is None
    )
    # With a third participant every line is mail.
    third = await _Thread(env, agent, person, other_agent).open()
    assert await third.mail("state", agent, person, "state: working", STATE) is None


@pytest.mark.asyncio
async def test_the_newest_line_of_each_key_is_pointed_at(privacy_app):
    env = privacy_app
    agent, person = _agent(env, "alice"), await _person(env, "pointer-person")
    thread = await _Thread(env, agent, person).open()
    # A thread that starts with a line is listed by it.
    assert (
        await thread.mail(
            "parent",
            agent,
            person,
            f"parent: {OTHER}",
            {"key": "parent", "value": OTHER},
        )
        == "parent"
    )
    assert (await thread.summary(person))["last_message_id"] == thread.ids["parent"]
    await thread.mail(
        "title-1", agent, person, "title: One", {"key": "title", "value": "One"}
    )
    await thread.mail("hello", agent, person, "Hello")
    await thread.mail(
        "title-2", person, agent, "title: Two", {"key": "title", "value": "Two"}
    )
    await thread.mail(
        "thinking",
        agent,
        person,
        "thinking: Reading",
        {"key": "thinking", "value": "Reading"},
    )
    item = await thread.item(person)
    names = {str(v): k for k, v in thread.ids.items()}
    assert [names[m.message_id] for m in item.thread_lines] == ["parent", "title-2"]
    assert item.last_message_preview == "Hello"
    assert all(m.verification_status == "verified" for m in item.thread_lines)
    # The MCP reader gets neither field.
    page = await list_conversations_for_auth(
        thread.db, person.auth, conversation_type="mail"
    )
    assert all(
        c.thread_lines is None and c.state_evidence is None for c in page.conversations
    )


@pytest.mark.asyncio
async def test_a_read_receipt_is_quiet_and_never_the_state(privacy_app):
    env = privacy_app
    agent, person = _agent(env, "alice"), await _person(env, "receipt-person")
    thread = await _Thread(env, agent, person).open()
    await thread.mail("question", person, agent, "Can you look at the login?")
    waiting = {"key": "state", "value": "waiting", "on": f"thread:{OTHER}"}
    assert (
        await thread.mail(
            "waiting", agent, person, f"state: waiting\non: thread:{OTHER}", waiting
        )
        == "state"
    )
    receipt = {
        "key": "state",
        "value": "read",
        "answers": str(thread.ids["question"]),
    }
    # The receipt is a quiet line of the key state: out of unread, wakes
    # nobody...
    assert await thread.mail("read", agent, person, "state: read", receipt) == "state"
    assert (await thread.summary(person))["unread_count"] == 0
    # ...and the waiting before it still holds: the service points at it.
    item = await thread.item(person)
    names = {str(v): k for k, v in thread.ids.items()}
    assert [names[m.message_id] for m in item.thread_lines] == ["waiting"]
    # A read that names no message, or says more, is mail.
    assert (
        await thread.mail(
            "bare", agent, person, "state: read", {"key": "state", "value": "read"}
        )
        is None
    )
    noted = {**receipt, "note": "seen"}
    assert await thread.mail("noted", agent, person, "state: read seen", noted) is None
    assert (await thread.summary(person))["unread_count"] == 2
