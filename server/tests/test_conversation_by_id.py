"""GET /v1/conversations/{id}: one caller's list item, by key (aweb-aegq.4.11.2)."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from aweb.auth_context import GrantContext
from aweb.identity_auth_deps import MessagingAuth, get_messaging_auth
from aweb.identity_grant_auth import required_grant_scope
from test_conversation_summary_budget import _add_history, _measure
from test_conversations_http import _build_test_app
from test_dashboard_privacy import TEAM, _request, registered_privacy_app
from test_participant_identity_migration import seed_historical_mail
from test_mcp_mail_conversation_parity import mail_server  # noqa: F401

__all__ = ["mail_server", "registered_privacy_app"]

NOT_FOUND = {"detail": {"code": "conversation_not_found"}}


async def _seed(env):
    """A mail thread, a chat and a legacy mail between alice and bob; carol is in none."""
    alice, bob = env.actors["alice"], env.actors["bob"]
    mail = await _request(
        env,
        "alice",
        "POST",
        "/v1/messages",
        {"to_did": bob.did, "subject": "By ID", "body": "first"},
    )
    assert mail.status_code == 200, mail.text
    thread = mail.json()["conversation_id"]
    reply = await _request(
        env,
        "bob",
        "POST",
        "/v1/messages",
        {"to_did": alice.did, "conversation_id": thread, "body": "second"},
    )
    assert reply.status_code == 200, reply.text
    chat = await _request(
        env,
        "alice",
        "POST",
        "/v1/chat/sessions",
        {"to_dids": [bob.did], "message": "chat body"},
    )
    assert chat.status_code == 200, chat.text
    legacy = await seed_historical_mail(env.db, sender=bob.did, recipient=alice.did)
    return {"mail": thread, "chat": chat.json()["session_id"], "legacy": str(legacy)}


def _grant_auth(env, scopes):
    actor = env.actors["alice"]
    return MessagingAuth(
        did_key=actor.did,
        did_aw=None,
        address=None,
        team_id=TEAM,
        alias="alice",
        agent_id=str(actor.id),
        grant=GrantContext(
            grant_id=str(uuid4()),
            session_did_key="did:key:grant-session",
            issuing_certificate_id="cert-1",
            scopes=scopes,
            expires_at=datetime.now(timezone.utc),
        ),
    )


@pytest.mark.asyncio
async def test_each_list_item_reads_the_same_by_its_id(registered_privacy_app):
    env = registered_privacy_app
    ids = await _seed(env)
    for alias in ("alice", "bob"):
        listed = await _request(env, alias, "GET", "/v1/conversations")
        assert listed.status_code == 200, listed.text
        items = listed.json()["conversations"]
        # A legacy mail is its own item, read by its message ID.
        assert {
            item["conversation_id"] or item["legacy_message_id"] for item in items
        } == set(ids.values())
        for item in items:
            key = item["conversation_id"] or item["legacy_message_id"]
            read = await _request(env, alias, "GET", f"/v1/conversations/{key}")
            assert read.status_code == 200, read.text
            assert read.json() == item, key


@pytest.mark.asyncio
async def test_unknown_and_not_yours_read_the_same(registered_privacy_app):
    env = registered_privacy_app
    ids = await _seed(env)
    answers = [
        await _request(env, "carol", "GET", f"/v1/conversations/{key}")
        for key in (*ids.values(), str(uuid4()), "not-an-id")
    ]
    assert [(a.status_code, a.json()) for a in answers] == [(404, NOT_FOUND)] * 5
    # The unread-count route keeps its own path.
    counts = await _request(
        env,
        "alice",
        "GET",
        f"/v1/conversations/unread-counts?participant_did={env.actors['bob'].did}",
    )
    assert counts.status_code == 200, counts.text


@pytest.mark.asyncio
async def test_a_grant_reads_only_the_kind_it_may_and_learns_nothing_else(
    registered_privacy_app,
):
    assert required_grant_scope("GET", "/v1/conversations/x") is None
    with pytest.raises(Exception) as refused:
        required_grant_scope("POST", "/v1/conversations/x")
    assert getattr(refused.value, "status_code", None) == 403
    env = registered_privacy_app
    ids = await _seed(env)
    app = _build_test_app(env.db, AsyncMock())
    caller = {}

    async def _override():
        return caller["auth"]

    app.dependency_overrides[get_messaging_auth] = _override
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        caller["auth"] = _grant_auth(env, ("mail.read",))
        mail = await client.get(f"/v1/conversations/{ids['mail']}")
        legacy = await client.get(f"/v1/conversations/{ids['legacy']}")
        chat_denied = await client.get(f"/v1/conversations/{ids['chat']}")
        caller["auth"] = _grant_auth(env, ("chat.read",))
        chat = await client.get(f"/v1/conversations/{ids['chat']}")
        mail_denied = await client.get(f"/v1/conversations/{ids['mail']}")
    assert (mail.status_code, legacy.status_code, chat.status_code) == (200, 200, 200)
    # Not 403: a refusal by scope would say the chat exists.
    assert (chat_denied.status_code, chat_denied.json()) == (404, NOT_FOUND)
    assert (mail_denied.status_code, mail_denied.json()) == (404, NOT_FOUND)


@pytest.mark.asyncio
async def test_rows_read_do_not_grow_with_the_thread(mail_server):
    env = mail_server
    await _add_history(env, threads=1500, isolated=True)
    thread = await _add_history(env, threads=1)
    observed = []
    for length in (10, 10000):
        await _add_history(
            env, length=length - (1 if length == 10 else 10), existing=thread
        )
        await env.db.execute("ANALYZE")
        item, rows, plan = await _measure(
            env,
            f"/v1/conversations/{thread}",
            "fetch_all",
            lambda sql: "cp.conversation_id = $2::uuid" in sql,
            {"messages", "conversation_participants", "chat_participant_state"},
        )
        assert item["conversation_id"] == str(thread)
        assert item["unread_count"] == length
        observed.append(rows)
        print(f"length={length} rows={rows} ms={plan['Execution Time']}")
    assert observed[1] <= observed[0] <= 20, observed
