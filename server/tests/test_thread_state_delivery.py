"""Signed thread notices can refresh history without delivering actionable mail."""

import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest

from awid.signing import canonical_json_bytes, sign_message
from aweb.agent_wake import AgentWakePublisher, did_wake_key, wake_mark
from aweb.migrations import apply_native_migrations, pending_native_migrations
from test_coordination_state_http import request_as
from test_events_http import _http_events, _next_named, privacy_app

__all__ = ["privacy_app"]


def _signed_followup(
    env, conversation_id, *, act, body="Resolved.", subject="Re: Schedule"
):
    alice = env.actors["alice"]
    fields = {
        "type": "mail",
        "message_id": str(uuid4()),
        "conversation_id": conversation_id,
        "from": "alice",
        "from_did": alice.did,
        "to": "",
        "to_did": "",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": subject,
        "body": body,
    }
    if act is not None:
        fields["thread_act"] = act
    raw = canonical_json_bytes(fields)
    return {
        key: fields[key]
        for key in (
            "message_id",
            "conversation_id",
            "from_did",
            "timestamp",
            "subject",
            "body",
        )
    } | {"signature": sign_message(alice.sk, raw), "signed_payload": raw.decode()}


async def _send_followup(env, payload, *, alias="alice"):
    return await request_as(
        env, alias=alias, method="POST", path="/v1/messages", payload=payload
    )


async def _read_as_bob(env, path):
    response = await request_as(env, alias="bob", method="GET", path=path)
    assert response.status_code == 200, response.text
    return response.json()


async def _acknowledged_thread(env):
    response = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/messages",
        payload={
            "to_agent_id": str(env.actors["bob"].id),
            "subject": "Schedule",
            "body": "Tomorrow?",
        },
    )
    assert response.status_code == 200, response.text
    first = response.json()
    response = await request_as(
        env, alias="bob", method="POST", path=f"/v1/messages/{first['message_id']}/ack"
    )
    assert response.status_code == 200, response.text
    return first["conversation_id"]


@pytest.mark.asyncio
async def test_thread_state_notice_refreshes_history_and_does_not_publish_agent_wake(
    privacy_app,
):
    env = privacy_app
    cid = await _acknowledged_thread(env)
    bob = env.actors["bob"]
    wake_key = wake_mark(did_wake_key(bob.did), "mail")
    before = await env.redis.get(wake_key)
    publisher = AgentWakePublisher(env.redis)
    env.app.state.agent_wake_publisher = publisher
    try:
        async with env.redis.pubsub() as passive:
            await passive.subscribe(f"events:{bob.id}")
            subscribed = await passive.get_message(timeout=5)
            assert subscribed and subscribed["type"] == "subscribe"
            for act, body in (("resolve", "Resolved."), ("reopen", "Reopened.")):
                payload = _signed_followup(env, cid, act={"act": act}, body=body)
                reply = await _send_followup(env, payload)
                assert reply.status_code == 200, reply.text
                mid = reply.json()["message_id"]
                assert mid == payload["message_id"]
                assert reply.json()["conversation_id"] == cid

                published = await passive.get_message(timeout=5)
                assert published and published["type"] == "message"
                event = json.loads(published["data"])
                assert (event["type"], event["message_id"]) == (
                    "message.delivered",
                    mid,
                )
                # Read like a visible conversation responding to the passive
                # event. The committed row and original attestation are there.
                history = await _read_as_bob(env, f"/v1/messages/conversations/{cid}")
                entry = next(m for m in history["messages"] if m["message_id"] == mid)
                assert entry["signed_payload"] == payload["signed_payload"]
                assert entry["verification_status"] == "verified"
                assert entry["read_at"] is None

                exact = await _read_as_bob(env, f"/v1/messages/inbox?message_id={mid}")
                assert [row["message_id"] for row in exact["messages"]] == [mid]
                actionable = await _read_as_bob(
                    env, f"/v1/messages/inbox?unread_only=true&message_id={mid}"
                )
                assert actionable["messages"] == []

                again = await _send_followup(env, payload)
                assert again.status_code == 200, again.text
                assert again.json()["message_id"] == mid
                assert (
                    sum(
                        name == "message.sent" and context["message_id"] == mid
                        for name, context in env.dispatched
                    )
                    == 1
                )
                response = await request_as(
                    env, alias="carol", method="GET", path=f"/v1/messages/{mid}"
                )
                assert response.status_code == 404
            assert await _read_as_bob(env, "/v1/messages/unread-count") == {
                "unread_count": 0
            }
            listed = await _read_as_bob(env, "/v1/conversations?conversation_type=mail")
            thread = next(
                item
                for item in listed["conversations"]
                if item["conversation_id"] == cid
            )
            assert thread["unread_count"] == 0
    finally:
        await publisher.close()
    assert await env.redis.get(wake_key) == before


@pytest.mark.asyncio
async def test_user_mail_cannot_be_mistaken_for_a_thread_state_notice(privacy_app):
    env = privacy_app
    cid = await _acknowledged_thread(env)
    sent = []
    for act, body, subject in (
        (None, "Resolved.", "Re: Schedule"),
        ({"act": "resolve", "extra": True}, "Resolved.", "Re: Schedule"),
        ({"act": "resolve"}, "Resolved. Can we start now?", "Re: Schedule"),
        ({"act": "resolve"}, "Resolved.", "Can we start now?"),
    ):
        reply = await _send_followup(
            env, _signed_followup(env, cid, act=act, body=body, subject=subject)
        )
        assert reply.status_code == 200, reply.text
        sent.append(reply.json()["message_id"])
    async with _http_events(env) as (frames, _):
        actual = [
            (await _next_named(frames, "actionable_mail"))["message_id"] for _ in sent
        ]
    assert actual == sent


@pytest.mark.asyncio
async def test_native_upgrade_verifies_retained_notice_before_suppressing_replay(
    privacy_app,
):
    env = privacy_app
    cid = await _acknowledged_thread(env)
    valid = _signed_followup(env, cid, act={"act": "resolve"})
    invalid = _signed_followup(env, cid, act={"act": "reopen"}, body="Reopened.")
    bob = env.actors["bob"]
    # Write rows in the pre-003 shape, including an unverifiable legacy
    # signature. NULL is what migration 003 leaves on every old row.
    for payload in (valid, invalid):
        await env.db.execute(
            """
            INSERT INTO {{tables.messages}}
                (message_id, conversation_id, from_did, to_did, subject, body,
                 signature, signed_payload, thread_state_notice)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)
            """,
            UUID(payload["message_id"]),
            UUID(cid),
            payload["from_did"],
            bob.did,
            payload["subject"],
            payload["body"],
            valid["signature"],
            payload["signed_payload"],
        )
    readiness = await pending_native_migrations(env.db)
    assert readiness.pending == ()
    assert not readiness.ready
    assert readiness.pending_thread_state_notices
    await apply_native_migrations(env.db)
    assert (await pending_native_migrations(env.db)).ready
    await apply_native_migrations(env.db)
    async with _http_events(env) as (frames, _):
        event = await _next_named(frames, "actionable_mail")
        assert event["message_id"] == invalid["message_id"]
        assert event["unread_count"] == 1
    history = await _read_as_bob(env, f"/v1/messages/conversations/{cid}")
    assert {valid["message_id"], invalid["message_id"]} <= {
        m["message_id"] for m in history["messages"]
    }
