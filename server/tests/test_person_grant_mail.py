"""What a session grant of a verified person may post.

docs/identity.md, "For a person whose key the service holds": under a grant
whose subject is a verified person, the server refuses a mail that does not
carry a signature under that person's current key, and refuses a draft; and it
announces that it does.
"""

from datetime import datetime, timezone
import json
from uuid import uuid4

import pytest

from awid.identity_observation import IdentityKind
from awid.signing import canonical_payload, sign_message
from messaging_actor_support import admit_privacy_actor
from test_events_http import privacy_app
from test_identity_grants import _grant_headers
from test_mail_changes_before_cutover import _mint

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
async def test_an_agents_grant_sends_and_drafts_as_before(privacy_app):
    env = privacy_app
    agent = await admit_privacy_actor(env, "bob", kind=IdentityKind.AGENT)
    grant = await _mint(env, agent, ["mail.send"])
    unsigned = {"to_alias": "alice", "subject": "Plan", "body": "from an agent"}
    sent = await _under_grant(env, grant, "POST", "/v1/messages", unsigned)
    assert sent.status_code == 200, sent.text
    path, draft = _draft(sent.json())
    shown = await _under_grant(env, grant, "POST", path, draft)
    assert shown.status_code == 202, shown.text


@pytest.mark.asyncio
async def test_the_server_announces_the_rule(privacy_app):
    env = privacy_app
    person = await admit_privacy_actor(env, "bob", kind=IdentityKind.HUMAN)
    grant = await _mint(env, person, ["mail.read"])
    answer = await _under_grant(env, grant, "GET", "/v1/messaging/capabilities")
    assert answer.status_code == 200, answer.text
    assert "person-grant-signed-mail-v1" in answer.json()["implemented"]
    assert "person-grant-signed-mail-v1" in answer.json()["enabled"]
