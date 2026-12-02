"""B5(d): an ordinary sender's standing is decided before an outbound remote send.

A federated delivery cannot be rolled back, so the standing decision comes
before the dispatch, never as a refusal after it (protocol coordination
4a99e8b9). The deny here applies after admission, while the send reads its
target's address, and before any delivery.
"""

# ruff: noqa: F811 -- pytest imports the real shared fixture by name.

import base64
import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from awid.member_standing import FeedFollower
from awid.signing import canonical_json_bytes, sign_message
from chat_pair_support import route_pair  # noqa: F401
from test_member_standing import Registry
from test_messages_http import _record_federation, _registered_routing_pair

from aweb.standing_admission import StandingFeeds


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _exact(moment):
    """An exact time: the test models zero clock uncertainty explicitly."""
    from awid.standing_clock import TimeInterval

    return TimeInterval(moment, moment, "exact test time")


def _qualified():
    return _exact(_now())


async def _standing_for(node, actor, monkeypatch):
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    row = await node.db.fetch_one(
        "SELECT standing_certificate_sha256, standing_issuer FROM {{tables.agents}} "
        "WHERE agent_id=$1",
        UUID(actor.agent_id),
    )
    assert row["standing_issuer"], "the sender's live connect binds its row"
    registry = Registry(issuer=row["standing_issuer"])
    feeds = StandingFeeds(clock=_qualified)
    follower = FeedFollower(
        issuer=registry.issuer,
        reader=None,
        clock=_qualified,
        pinned_key=registry.verify_key,
    )
    observed = _now().replace(microsecond=0)
    follower.view.apply(registry.range(0, observed=observed), now=_qualified())
    feeds.add(follower)
    node.server.app.state.standing_feeds = feeds
    handle = registry.new_handle()
    statement = registry.statement(
        cut=0,
        handle=handle,
        observed=observed,
        member_did_key=actor.did_key,
        fingerprint=row["standing_certificate_sha256"],
    )
    return registry, follower, handle, statement


def _deny_when_read(registry_app, path, deny):
    """Apply the deny when the send reads ``path`` from its target registry."""
    stack = registry_app.middleware_stack or registry_app.build_middleware_stack()

    async def hook(scope, receive, send):
        if scope.get("type") == "http" and scope.get("path") == path:
            deny()
        await stack(scope, receive, send)

    registry_app.middleware_stack = hook


def _team_headers(origin, actor, *, path, body, statement):
    timestamp = _now().isoformat()
    signed = {
        "v": 2,
        "aud": origin,
        "method": "POST",
        "path": path,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "timestamp": timestamp,
        "team_id": actor.team_id,
        "standing": [statement],
    }
    canonical = canonical_json_bytes(signed)
    return {
        "Authorization": f"DIDKey {actor.did_key} {sign_message(actor.signing_key, canonical)}",
        "X-AWEB-Timestamp": timestamp,
        "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(canonical)
        .rstrip(b"=")
        .decode(),
        "X-AWID-Team-Certificate": actor.certificate,
        "Content-Type": "application/json",
        "User-Agent": "aw/1.36.44 (test/test)",
    }


def _remote_mail(alice, bob):
    message_id, conversation_id = str(uuid4()), str(uuid4())
    timestamp = _now().replace(microsecond=0).isoformat().replace("+00:00", "Z")
    signed_payload = canonical_json_bytes(
        {
            "body": "hello",
            "conversation_id": conversation_id,
            "from": alice.address,
            "from_did": alice.did_key,
            "from_stable_id": alice.stable_id,
            "message_id": message_id,
            "subject": "standing before dispatch",
            "timestamp": timestamp,
            "to": bob.address,
            "to_did": bob.did_key,
            "to_stable_id": bob.stable_id,
            "type": "mail",
        }
    ).decode()
    return {
        "to_address": bob.address,
        "subject": "standing before dispatch",
        "body": "hello",
        "conversation_id": conversation_id,
        "message_id": message_id,
        "timestamp": timestamp,
        "from_did": alice.did_key,
        "signature": sign_message(alice.signing_key, signed_payload.encode()),
        "signed_payload": signed_payload,
    }


def _remote_chat(alice, bob):
    session_id, message_id = str(uuid4()), str(uuid4())
    timestamp = _now().replace(microsecond=0).isoformat().replace("+00:00", "Z")
    signed_payload = canonical_json_bytes(
        {
            "body": "hello remote chat",
            "conversation_id": session_id,
            "from": alice.address,
            "from_did": alice.did_key,
            "from_stable_id": alice.stable_id,
            "message_id": message_id,
            "timestamp": timestamp,
            "to": bob.address,
            "to_did": bob.did_key,
            "to_stable_id": bob.stable_id,
            "type": "chat",
            "wait_seconds": 30,
        }
    ).decode()
    return {
        "session_id": session_id,
        "to_addresses": [bob.address],
        "message": "hello remote chat",
        "wait_seconds": 30,
        "from_did": alice.did_key,
        "message_id": message_id,
        "timestamp": timestamp,
        "signature": sign_message(alice.signing_key, signed_payload.encode()),
        "signed_payload": signed_payload,
    }


_SENDS = {
    "mail": ("/v1/messages", _remote_mail),
    "chat": ("/v1/chat/sessions", _remote_chat),
}


async def _remote_send_with_deny_at_resolution(
    route_pair, monkeypatch, *, kind: str, deny: bool
):
    world = await _registered_routing_pair(route_pair)
    alice, bob = world.source.actor, world.target.actor
    source = world.source.node
    remote_requests = _record_federation(source)
    registry, follower, handle, statement = await _standing_for(
        source, alice, monkeypatch
    )

    applied = []

    def apply_deny():
        applied.append(True)
        registry.invalidate(handle)
        moment = _now().replace(microsecond=0)
        follower.view.apply(registry.range(0, observed=moment), now=_qualified())

    if deny:
        address_path = f"/v1/namespaces/{bob.address.split('/')[0]}/addresses/bob"
        _deny_when_read(world.target.node.registry.app, address_path, apply_deny)
    path, build = _SENDS[kind]
    body = json.dumps(build(alice, bob)).encode()
    response = await source.client.post(
        path,
        content=body,
        headers=_team_headers(
            source.origin, alice, path=path, body=body, statement=statement
        ),
    )
    assert bool(applied) == deny, "the deny applies while the send resolves its target"
    return response, remote_requests


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_deny_applied_before_a_remote_dispatch_sends_nothing(
    route_pair, monkeypatch, kind
):
    response, remote_requests = await _remote_send_with_deny_at_resolution(
        route_pair, monkeypatch, kind=kind, deny=True
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["code"] == "standing_denied"
    assert remote_requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_remote_send_with_standing_unchanged_is_delivered(
    route_pair, monkeypatch, kind
):
    response, remote_requests = await _remote_send_with_deny_at_resolution(
        route_pair, monkeypatch, kind=kind, deny=False
    )
    assert response.status_code == 200, response.text
    assert len(remote_requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("deny", [True, False], ids=["deny", "unchanged"])
async def test_a_replacing_remote_chat_closes_the_old_session_only_with_standing(
    route_pair, monkeypatch, deny
):
    """An external chat that replaces the pair's session closes the old one
    locally before dispatch; that close is the sender's ordinary write and is
    fenced (protocol coordination 9d1a34ce)."""
    world = await _registered_routing_pair(route_pair)
    alice, bob = world.source.actor, world.target.actor
    source = world.source.node
    _record_federation(source)
    registry, follower, handle, statement = await _standing_for(
        source, alice, monkeypatch
    )

    async def send():
        body = json.dumps(_remote_chat(alice, bob)).encode()
        return await source.client.post(
            "/v1/chat/sessions",
            content=body,
            headers=_team_headers(
                source.origin,
                alice,
                path="/v1/chat/sessions",
                body=body,
                statement=statement,
            ),
        )

    import asyncio

    first = await send()
    assert first.status_code == 200, first.text
    first_session = first.json()["session_id"]

    async with source.db.transaction() as holder:
        # The replacing send's close waits on the old conversation row.
        await holder.fetch_one(
            "SELECT 1 FROM {{tables.conversations}} WHERE conversation_id=$1::uuid "
            "FOR UPDATE",
            first_session,
        )
        waiting = asyncio.create_task(send())
        for _ in range(200):
            if await source.db.fetch_val(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                "AND datname = current_database()"
            ):
                break
            await asyncio.sleep(0.025)
        else:
            raise AssertionError("the replacing send never waited on the old session")
        if deny:
            registry.invalidate(handle)
            moment = _now().replace(microsecond=0)
            follower.view.apply(registry.range(0, observed=moment), now=_qualified())
    second = await waiting
    status = await source.db.fetch_val(
        "SELECT status FROM {{tables.conversations}} WHERE conversation_id=$1::uuid",
        first_session,
    )
    if deny:
        assert second.status_code == 403, second.text
        assert status != "closed"
    else:
        assert second.status_code == 200, second.text
        assert status == "closed"
