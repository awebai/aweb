"""What a session grant of a verified person may post.

docs/identity.md, "For a person whose key the service holds": under a grant
whose subject is a verified person, the server refuses a mail that does not
carry a signature under that person's current key, and refuses a draft; and it
announces that it does.
"""

import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from awid.identity_observation import IdentityKind
from awid.signing import canonical_payload, sign_message
from messaging_actor_support import admit_privacy_actor
from test_coordination_state_http import request_as
from test_dashboard_privacy import TEAM
from test_events_http import privacy_app
from test_identity_grants import _grant_headers
from test_mail_changes_before_cutover import _mint

from aweb.auth_context import MessagingAuth
from aweb.messaging.mail_fields import mail_fields
from aweb.messaging.mail_route import resolve_mail_route
from aweb.messaging.runtime import messaging_runtime

__all__ = ["privacy_app"]


async def _under_grant(env, grant, method, path, payload=None):
    grant_id, session_key, session_did = grant
    body = json.dumps(payload).encode() if payload is not None else b""
    return await env.client.request(
        method,
        path,
        content=body,
        headers=_grant_headers(
            signing_key=session_key,
            did_key=session_did,
            grant_id=grant_id,
            method=method,
            path=path,
            body=body,
            aud=env.app.state.public_origin,
        ),
    )


def _mail(env, sender, body, *, signing_key):
    """A new plain mail from sender to alice, signed with signing_key."""
    alice = env.actors["alice"]
    message_id, conversation_id = str(uuid4()), str(uuid4())
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    signed_payload = canonical_payload(
        {
            "type": "mail",
            "from": sender.stable_id,
            "from_did": sender.did,
            "from_stable_id": sender.stable_id,
            "to": "alice",
            "to_did": alice.did,
            "subject": "Plan",
            "body": body,
            "message_id": message_id,
            "conversation_id": conversation_id,
            "timestamp": timestamp,
        }
    )
    return {
        "to_alias": "alice",
        "subject": "Plan",
        "body": body,
        "message_id": message_id,
        "conversation_id": conversation_id,
        "timestamp": timestamp,
        "from_did": sender.did,
        "signature": sign_message(signing_key, signed_payload),
        "signed_payload": signed_payload.decode(),
    }


async def _stored(env, body):
    return await env.db.fetch_all(
        "SELECT signature FROM {{tables.messages}} WHERE body = $1", body
    )


@pytest.mark.asyncio
async def test_a_persons_grant_posts_only_what_the_persons_key_signed(privacy_app):
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.read", "mail.send"])

    unsigned = {"to_alias": "alice", "subject": "Plan", "body": "unsigned"}
    refused = await _under_grant(env, grant, "POST", "/v1/messages", unsigned)
    assert refused.status_code == 403, refused.text
    assert refused.json()["reason"] == "person_signature_required"
    assert await _stored(env, "unsigned") == []

    # The session key is not the person's key, and signs nothing for them.
    by_session = _mail(env, person, "by the session", signing_key=grant[1])
    refused = await _under_grant(env, grant, "POST", "/v1/messages", by_session)
    assert refused.status_code == 422, refused.text
    assert await _stored(env, "by the session") == []

    mail = _mail(env, person, "by the person", signing_key=person.sk)
    sent = await _under_grant(env, grant, "POST", "/v1/messages", mail)
    assert sent.status_code == 200, sent.text
    # The same bytes again are the same mail, sent once.
    again = await _under_grant(env, grant, "POST", "/v1/messages", mail)
    assert again.status_code == 200, again.text
    assert again.json()["message_id"] == mail["message_id"]
    rows = await _stored(env, "by the person")
    assert [row["signature"] for row in rows] == [mail["signature"]]

    # A continuation is refused by the same rule.
    unsigned = {"conversation_id": sent.json()["conversation_id"], "body": "more"}
    refused = await _under_grant(env, grant, "POST", "/v1/messages", unsigned)
    assert refused.status_code == 403, refused.text
    assert await _stored(env, "more") == []


def _team_auth(actor, alias, *, did_aw=None):
    return MessagingAuth(
        did_key=actor.did,
        did_aw=did_aw,
        address=None,
        team_id=TEAM,
        alias=alias,
        agent_id=str(actor.id),
        verified_team_id=TEAM,
    )


def _custody_mail(auth, signing_key, route, **said):
    """What custody signs, from the route and the recorded act alone."""
    message_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fields = mail_fields(
        sender=route.sender,
        sender_did_key=auth.did_key,
        sender_did_aw=auth.did_aw,
        to=route.to,
        to_did=route.to_did,
        to_stable_id=route.to_stable_id,
        conversation_id=route.conversation_id,
        message_id=message_id,
        timestamp=timestamp,
        subject="Colour",
        **said,
    )
    signed_payload = canonical_payload(fields)
    return {
        "subject": fields["subject"],
        "body": fields["body"],
        "message_id": message_id,
        "conversation_id": fields["conversation_id"],
        "timestamp": timestamp,
        "from_did": auth.did_key,
        "signature": sign_message(signing_key, signed_payload),
        "signed_payload": signed_payload.decode(),
    }


@pytest.mark.asyncio
async def test_a_held_persons_acts_from_the_record_move_the_thread(privacy_app):
    env = privacy_app
    bob = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, bob, ["mail.read", "mail.send"])
    person = _team_auth(bob, "bob", did_aw=bob.stable_id)
    # An agent under a machine: its did:key is its only identity.
    alice = env.actors["alice"]
    agent = _team_auth(alice, "alice")
    runtime = messaging_runtime(env.app.state)

    async def route(auth, **to):
        return await resolve_mail_route(env.infra, auth, runtime, source="test", **to)

    async def person_sends(mail, **to):
        sent = await _under_grant(env, grant, "POST", "/v1/messages", {**to, **mail})
        assert sent.status_code == 200, sent.text
        return mail["message_id"]

    async def thread_state(conversation_id):
        row = await env.db.fetch_one(
            "SELECT state_answer_message_id, state_resolve_message_id"
            " FROM {{tables.conversations}} WHERE conversation_id = $1::uuid",
            conversation_id,
        )
        return tuple(value and str(value) for value in row.values())

    first = await route(person, to="alice")
    thread = {"conversation_id": first.conversation_id}
    await person_sends(
        _custody_mail(person, bob.sk, first, body="Pick a colour."), to_alias="alice"
    )

    async def person_acts(act):
        return await person_sends(
            _custody_mail(person, bob.sk, await route(person, **thread), thread_act=act)
        )

    async def agent_asks():
        ask = _custody_mail(
            agent,
            alice.sk,
            await route(agent, **thread),
            body="Which one?",
            thread_act={"act": "ask", "v": 2, "choices": ["Red", "Blue"]},
        )
        asked = await request_as(
            env, alias="alice", method="POST", path="/v1/messages", payload=ask
        )
        assert asked.status_code == 200, asked.text
        return ask["message_id"]

    async def state():
        return await thread_state(first.conversation_id)

    # Before any question, and over an open one, a resolve counts only when the
    # mail names the other party as its recipient.
    resolve = await person_acts({"act": "resolve"})
    assert await state() == (None, resolve)
    await person_acts({"act": "reopen"})
    await agent_asks()
    assert await state() == (None, None)
    dropped = await person_acts({"act": "resolve"})
    assert await state() == (dropped, dropped)
    await person_acts({"act": "reopen"})

    question = await agent_asks()
    assert await state() == (None, None)
    answer = await person_acts(
        {"act": "answer", "question": question, "choice": 2, "text": "Blue"}
    )
    assert await state() == (answer, None)


def _draft(mail):
    return (
        f"/v1/messages/conversations/{mail['conversation_id']}/draft",
        {
            "message_id": str(uuid4()),
            "in_reply_to": mail["message_id"],
            "seq": 1,
            "text": "so far",
        },
    )


@pytest.mark.asyncio
async def test_a_persons_grant_sends_no_draft(privacy_app):
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.send"])
    mail = _mail(env, person, "the thread", signing_key=person.sk)
    sent = await _under_grant(env, grant, "POST", "/v1/messages", mail)
    assert sent.status_code == 200, sent.text
    path, draft = _draft(mail)
    refused = await _under_grant(env, grant, "POST", path, draft)
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"]["code"] == "person_grant_no_drafts"


@pytest.mark.asyncio
async def test_a_persons_grant_sends_no_chat(privacy_app):
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["chat.read", "chat.send"])
    opening = {"to_aliases": ["alice"], "message": "hello"}
    # The person's own certificate is not a grant: it opens the session.
    opened = await request_as(
        env, alias="bob", method="POST", path="/v1/chat/sessions", payload=opening
    )
    assert opened.status_code == 200, opened.text
    session = f"/v1/chat/sessions/{opened.json()['session_id']}"

    for path, message in (
        ("/v1/chat/sessions", opening),
        (f"{session}/messages", {"body": "more"}),
        (f"{session}/messages", {"body": "wait", "hang_on": True}),
    ):
        refused = await _under_grant(env, grant, "POST", path, message)
        assert refused.status_code == 403, refused.text
        assert refused.json()["reason"] == "person_grant_no_chat"
    stored = await env.db.fetch_all("SELECT body FROM {{tables.chat_messages}}")
    assert [row["body"] for row in stored] == ["hello"]

    # Reading one's chats sends nothing.
    read = await _under_grant(
        env,
        grant,
        "POST",
        f"{session}/read",
        {"up_to_message_id": opened.json()["message_id"]},
    )
    assert read.status_code == 200, read.text


@pytest.mark.asyncio
async def test_a_person_with_no_presented_kind_is_still_that_person(privacy_app):
    # The server's own verified record of the member decides too, so a request
    # that shows no evidence of the kind escapes nothing.
    from aweb.person_grant import grant_subject_is_person

    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    row = await env.db.fetch_one(
        "SELECT agent_type, human_verified_key, did_key FROM {{tables.agents}}"
        " WHERE agent_id = $1",
        person.id,
    )
    assert grant_subject_is_person(None, dict(row))


@pytest.mark.asyncio
async def test_an_agents_grant_sends_drafts_and_chats_as_before(privacy_app):
    env = privacy_app
    agent = await admit_privacy_actor(env, "bob", kind=IdentityKind.AGENT)
    grant = await _mint(env, agent, ["mail.send", "chat.send"])
    unsigned = {"to_alias": "alice", "subject": "Plan", "body": "from an agent"}
    sent = await _under_grant(env, grant, "POST", "/v1/messages", unsigned)
    assert sent.status_code == 200, sent.text
    path, draft = _draft(sent.json())
    shown = await _under_grant(env, grant, "POST", path, draft)
    assert shown.status_code == 202, shown.text
    said = await _under_grant(
        env,
        grant,
        "POST",
        "/v1/chat/sessions",
        {"to_aliases": ["alice"], "message": "from an agent"},
    )
    assert said.status_code == 200, said.text


@pytest.mark.asyncio
async def test_the_server_announces_the_rule(privacy_app):
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.read"])
    answer = await _under_grant(env, grant, "GET", "/v1/messaging/capabilities")
    assert answer.status_code == 200, answer.text
    assert "person-grant-signed-mail-v1" in answer.json()["implemented"]
    assert "person-grant-signed-mail-v1" in answer.json()["enabled"]
