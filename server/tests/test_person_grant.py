"""A person mints a session grant, and it reads their own mail and nothing else.

docs/identity.md, "A grant held by a service". Real HTTP aweb and AWID,
PostgreSQL and Redis: the person's team certificate signs the mint, and every
request under the grant is signed with the session key alone.
"""

from __future__ import annotations

import json
from uuid import UUID

from request_signing import team_auth
import pytest

from awid.identity_observation import IdentityKind
from messaging_actor_support import admit_privacy_actor
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_identity_grants import _grant_headers, _session_keypair

__all__ = ["privacy_app"]

SERVICE_SCOPES = ["mail.read", "events.read", "contacts.read", "contacts.write"]


async def _signed(env, actor, method, path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else b""
    return await env.client.request(
        method,
        path,
        content=body,
        auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
        headers={"Content-Type": "application/json"},
    )


class _Grant:
    """The holder of a session key: it has no certificate and no person key."""

    def __init__(self, env, grant_id, signing_key, did_key):
        self.env, self.grant_id = env, grant_id
        self.signing_key, self.did_key = signing_key, did_key

    async def request(self, method, path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        return await self.env.client.request(
            method,
            path,
            content=body,
            headers=_grant_headers(
                signing_key=self.signing_key,
                did_key=self.did_key,
                grant_id=self.grant_id,
                method=method,
                path=path,
                body=body,
                aud=self.env.app.state.public_origin,
            ),
        )


async def _person_with_grant(env, scopes=SERVICE_SCOPES):
    person = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        kind=IdentityKind.HUMAN,
        new_identity=True,
    )
    signing_key, did_key = _session_keypair()
    minted = await _signed(
        env,
        person,
        "POST",
        "/v1/identity-grants",
        {"grant_did_key": did_key, "scopes": scopes, "label": "https://service.test"},
    )
    assert minted.status_code == 200, minted.text
    assert minted.json()["subject_did_aw"] == person.stable_id
    return person, _Grant(env, minted.json()["grant_id"], signing_key, did_key)


async def _mail(env, sender, to_alias, subject):
    sent = await _signed(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_alias": to_alias, "subject": subject, "body": "text of " + subject},
    )
    assert sent.status_code == 200, sent.text
    return sent.json()


@pytest.mark.asyncio
async def test_a_persons_grant_reads_their_own_mail_only(privacy_app):
    env = privacy_app
    _, grant = await _person_with_grant(env)
    alice, carol = env.actors["alice"], env.actors["carol"]
    theirs = await _mail(env, alice, "dana", "for the person")
    others = await _mail(env, alice, "carol", "between two others")

    inbox = await grant.request("GET", "/v1/messages/inbox")
    assert inbox.status_code == 200, inbox.text
    assert [m["message_id"] for m in inbox.json()["messages"]] == [theirs["message_id"]]
    assert inbox.json()["messages"][0]["body"] == "text of for the person"

    own = await grant.request("GET", "/v1/messages/" + theirs["message_id"])
    assert own.status_code == 200, own.text
    threads = await grant.request("GET", "/v1/conversations?conversation_type=mail")
    assert threads.status_code == 200, threads.text
    assert [c["conversation_id"] for c in threads.json()["conversations"]] == [
        theirs["conversation_id"]
    ]

    # Mail between two other members is not the person's, so not the grant's.
    for path in (
        "/v1/messages/" + others["message_id"],
        "/v1/messages/conversations/" + others["conversation_id"],
        "/v1/conversations/" + others["conversation_id"],
    ):
        refused = await grant.request("GET", path)
        assert refused.status_code == 404, (path, refused.text)
    # The other member still reads it, so the refusal is the grant's subject.
    assert (
        await _signed(env, carol, "GET", "/v1/messages/" + others["message_id"])
    ).status_code == 200

    # Marking a mail read sends nothing: the grant's mail.read is enough,
    # with no mail.send.
    ack = await grant.request("POST", f"/v1/messages/{theirs['message_id']}/ack")
    assert ack.status_code == 200, ack.text
    unread = await grant.request("GET", "/v1/messages/inbox?unread_only=true")
    assert unread.status_code == 200, unread.text
    assert unread.json()["messages"] == []
    # Not another member's mail.
    other_ack = await grant.request("POST", f"/v1/messages/{others['message_id']}/ack")
    assert other_ack.status_code == 404, other_ack.text

    # The grant reads and writes the person's contacts, as its scopes say.
    contacts = await grant.request("GET", "/v1/contacts")
    assert contacts.status_code == 200, contacts.text


@pytest.mark.asyncio
async def test_a_persons_grant_sends_nothing_and_does_no_organisation_act(privacy_app):
    env = privacy_app
    _, grant = await _person_with_grant(env)
    _, other_key = _session_keypair()
    app = {
        "app_id": "logs",
        "origin": "https://app.test",
        "digest": "sha256:" + "0" * 64,
    }

    for method, path, payload in (
        # No mail in the person's name: the grant has no mail.send.
        ("POST", "/v1/messages", {"to_alias": "alice", "subject": "s", "body": "b"}),
        # Organisation and team acts, and a further grant.
        (
            "POST",
            "/v1/identity-grants",
            {"grant_did_key": other_key, "scopes": ["mail.read"]},
        ),
        ("POST", "/v1/apps/preview", {"origin": "https://app.test"}),
        ("POST", "/v1/apps/install", {**app, "granted_scopes": []}),
        ("POST", "/v1/apps/requests", {**app, "requested_scopes": []}),
        ("PATCH", "/v1/agents/me/inbound-mode", {"inbound_mode": "open"}),
        # Preparing a send, and reading what one gave, need a send scope.
        ("POST", "/v1/messaging/prepare", {}),
        ("GET", "/v1/messaging/ingress-results/n/k?input_hash=h", None),
    ):
        refused = await grant.request(method, path, payload)
        assert refused.status_code == 403, (path, refused.status_code, refused.text)
    # A grant is no credential at all where a member connects.
    connect = await grant.request("POST", "/v1/connect", {})
    assert connect.status_code == 401, connect.text
    # The index of every kind of thread needs chat.read too: a reader of mail
    # asks for mail.
    assert (await grant.request("GET", "/v1/conversations")).status_code == 403
    assert await env.db.fetch_value("SELECT COUNT(*) FROM {{tables.messages}}") == 0
    assert (
        await env.db.fetch_value(
            "SELECT COUNT(*) FROM {{tables.identity_session_grants}}"
        )
        == 1
    )


@pytest.mark.asyncio
async def test_the_person_ends_the_grant(privacy_app):
    env = privacy_app
    person, grant = await _person_with_grant(env)
    assert (await grant.request("GET", "/v1/messages/inbox")).status_code == 200

    listed = await _signed(env, person, "GET", "/v1/identity-grants")
    assert listed.status_code == 200, listed.text
    (shown,) = listed.json()["grants"]
    assert (shown["label"], shown["status"]) == ("https://service.test", "active")

    revoked = await _signed(
        env, person, "POST", f"/v1/identity-grants/{grant.grant_id}/revoke"
    )
    assert revoked.status_code == 200, revoked.text
    ended = await grant.request("GET", "/v1/messages/inbox")
    assert ended.status_code == 403, ended.text
    assert "revoked" in ended.text


@pytest.mark.asyncio
async def test_a_grant_that_only_sends_still_marks_a_mail_read(privacy_app):
    # Marking read is admitted with mail.read or mail.send: a sending grant
    # could always do it, and a reading grant now can
    # (docs/mail-and-chat.md, "The same copy from a service").
    env = privacy_app
    _, grant = await _person_with_grant(env, scopes=["mail.send"])
    mail = await _mail(env, env.actors["alice"], "dana", "for the person")
    assert (await grant.request("GET", "/v1/messages/inbox")).status_code == 403
    ack = await grant.request("POST", f"/v1/messages/{mail['message_id']}/ack")
    assert ack.status_code == 200, ack.text
    assert (
        await env.db.fetch_value(
            "SELECT read_at FROM {{tables.messages}} WHERE message_id=$1",
            UUID(mail["message_id"]),
        )
        is not None
    )


@pytest.mark.asyncio
async def test_a_grant_with_neither_mail_scope_marks_nothing_read(privacy_app):
    env = privacy_app
    _, grant = await _person_with_grant(env, scopes=["events.read", "contacts.read"])
    mail = await _mail(env, env.actors["alice"], "dana", "for the person")
    refused = await grant.request("POST", f"/v1/messages/{mail['message_id']}/ack")
    assert refused.status_code == 403, refused.text
    assert "outside grant scope" in refused.text
    assert (
        await env.db.fetch_value(
            "SELECT read_at FROM {{tables.messages}} WHERE message_id=$1",
            UUID(mail["message_id"]),
        )
        is None
    )


@pytest.mark.asyncio
async def test_a_grant_ends_itself_and_no_other(privacy_app):
    env = privacy_app
    person, other = await _person_with_grant(env)
    key, did = _session_keypair()
    minted = await _signed(
        env,
        person,
        "POST",
        "/v1/identity-grants",
        {"grant_did_key": did, "scopes": ["contacts.read"], "ttl_seconds": 600},
    )
    assert minted.status_code == 200, minted.text
    grant = _Grant(env, minted.json()["grant_id"], key, did)
    revoke = f"/v1/identity-grants/{grant.grant_id}/revoke"

    # Another grant of the same person is not its to end.
    refused = await grant.request(
        "POST", f"/v1/identity-grants/{other.grant_id}/revoke"
    )
    assert refused.status_code == 403, refused.text
    assert (await other.request("GET", "/v1/messages/inbox")).status_code == 200
    # Another session key does not end it.
    forged = _Grant(env, grant.grant_id, other.signing_key, other.did_key)
    assert (await forged.request("POST", revoke)).status_code == 403
    assert (await grant.request("GET", "/v1/contacts")).status_code == 200

    first = await grant.request("POST", revoke)
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "revoked"
    # The answer was lost: the same revoke is answered as the first was.
    again = await grant.request("POST", revoke)
    assert (again.status_code, again.json()) == (200, first.json())

    # The revoked grant gets that answer and nothing else.
    for method, path, payload in (
        ("GET", "/v1/contacts", None),
        ("GET", "/v1/identity-grants", None),
        ("GET", f"/v1/identity-grants/{grant.grant_id}/status", None),
        ("POST", f"/v1/identity-grants/{other.grant_id}/revoke", None),
        (
            "POST",
            "/v1/identity-grants",
            {"grant_did_key": _session_keypair()[1], "scopes": ["mail.read"]},
        ),
    ):
        ended = await grant.request(method, path, payload)
        assert ended.status_code == 403, (path, ended.status_code, ended.text)

    # The person sees it revoked, once, by the grant; their own revoke agrees.
    listed = await _signed(env, person, "GET", "/v1/identity-grants")
    status = {g["grant_id"]: g["status"] for g in listed.json()["grants"]}
    assert status == {grant.grant_id: "revoked", other.grant_id: "active"}
    theirs = await _signed(env, person, "POST", revoke)
    assert theirs.json() == first.json()
    audits = await env.db.fetch_all(
        "SELECT details FROM {{tables.audit_log}}"
        " WHERE event_type = 'identity_grant.revoke'"
    )
    (details,) = [row["details"] for row in audits]
    details = json.loads(details) if isinstance(details, str) else details
    assert details["by"] == "grant"
