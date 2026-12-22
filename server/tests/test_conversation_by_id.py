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
from member_rows import member_name_prefix
from test_conversation_summary_budget import _add_history, _measure
from test_conversations_http import _build_test_app, aweb_cloud_db
from test_dashboard_privacy import privacy_app
from test_mcp_mail_conversation_parity import mail_server  # noqa: F401

__all__ = ["aweb_cloud_db", "mail_server", "privacy_app"]

MAIL = "55555555-5555-4555-8555-555555555555"
CHAT = "22222222-2222-4222-8222-222222222222"
LEGACY = "44444444-4444-4444-8444-444444444444"
NOT_FOUND = {"detail": {"code": "conversation_not_found"}}


async def _seed(db):
    """A mail thread, a chat and a legacy mail between alice and bob; carol is in none."""
    await db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ('ops:acme.com', 'acme.com', 'ops', 'did:key:team')
        """
    )
    await db.execute(
        """
        INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, did_aw, address, alias, identity_scope, inbound_mode, name_prefix)
        VALUES
            ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'ops:acme.com', 'did:key:alice-current', 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'open', $1),
            ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'ops:acme.com', 'did:key:bob-current', 'did:aw:bob', 'acme.com/bob', 'bob', 'global', 'open', $2),
            ('cccccccc-cccc-4ccc-8ccc-cccccccccccc', 'ops:acme.com', 'did:key:carol-current', 'did:aw:carol', 'acme.com/carol', 'carol', 'global', 'open', $3)
        """,
        member_name_prefix("alice"),
        member_name_prefix("bob"),
        member_name_prefix("carol"),
    )
    await db.execute(
        f"""
        INSERT INTO {{{{tables.conversations}}}} (
            conversation_id, conversation_type, team_id, created_by_did, created_at, updated_at
        )
        VALUES ('{MAIL}', 'mail', 'ops:acme.com', 'did:aw:bob',
                NOW() - INTERVAL '3 hours', NOW() - INTERVAL '3 hours')
        """
    )
    await db.execute(
        f"""
        INSERT INTO {{{{tables.conversation_participants}}}} (
            conversation_id, did, agent_id, alias, address, transport_hint, role
        )
        VALUES
            ('{MAIL}', 'did:aw:alice', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'alice', 'acme.com/alice', 'to_alias', 'participant'),
            ('{MAIL}', 'did:aw:bob', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'bob', 'acme.com/bob', 'sender', 'initiator')
        """
    )
    for index, (sender, recipient) in enumerate(
        (("bob", "alice"), ("alice", "bob"), ("bob", "alice"))
    ):
        await db.execute(
            f"""
            INSERT INTO {{{{tables.messages}}}} (
                message_id, conversation_id, from_did, to_did, from_alias, to_alias,
                subject, body, priority, created_at
            )
            VALUES ($1, '{MAIL}', $2, $3, $4, $5, $6, $7, 'normal',
                    NOW() - INTERVAL '3 hours' + $8 * INTERVAL '1 minute')
            """,
            uuid4(),
            f"did:aw:{sender}",
            f"did:aw:{recipient}",
            sender,
            recipient,
            f"subject {index}",
            f"body {index}",
            index,
        )
    await db.execute(
        f"""
        INSERT INTO {{{{tables.messages}}}} (
            message_id, conversation_id, from_did, to_did, from_alias, to_alias,
            subject, body, priority, created_at
        )
        VALUES ('{LEGACY}', NULL, 'did:aw:bob', 'did:aw:alice', 'bob', 'alice',
                'legacy subject', 'legacy body', 'normal', NOW() - INTERVAL '2 hours')
        """
    )
    await db.execute(
        f"""
        INSERT INTO {{{{tables.chat_sessions}}}} (session_id, team_id, created_by, created_at)
        VALUES ('{CHAT}', 'ops:acme.com', 'alice', NOW() - INTERVAL '1 hour')
        """
    )
    await db.execute(
        f"""
        INSERT INTO {{{{tables.chat_participants}}}} (session_id, did, agent_id, alias, address)
        VALUES
            ('{CHAT}', 'did:aw:alice', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'alice', 'acme.com/alice'),
            ('{CHAT}', 'did:aw:bob', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'bob', 'acme.com/bob')
        """
    )
    await db.execute(
        f"""
        INSERT INTO {{{{tables.chat_messages}}}} (
            message_id, session_id, from_did, from_alias, body, created_at
        )
        VALUES ('33333333-3333-4333-8333-333333333333', '{CHAT}', 'did:aw:bob', 'bob',
                'chat body', NOW() - INTERVAL '1 hour')
        """
    )


def _auth(alias, scopes=None):
    agent_id = {"alice": "a", "bob": "b", "carol": "c"}[alias]
    agent_id = (
        f"{agent_id * 8}-{agent_id * 4}-4{agent_id * 3}-8{agent_id * 3}-{agent_id * 12}"
    )
    return MessagingAuth(
        did_key=f"did:key:{alias}-current",
        did_aw=f"did:aw:{alias}",
        address=f"acme.com/{alias}",
        team_id="ops:acme.com",
        alias=alias,
        agent_id=agent_id,
        grant=None
        if scopes is None
        else GrantContext(
            grant_id="99999999-9999-4999-8999-999999999999",
            session_did_key="did:key:grant-session",
            issuing_certificate_id="cert-1",
            scopes=scopes,
            expires_at=datetime.now(timezone.utc),
        ),
    )


async def _client_for(db):
    app = _build_test_app(db, AsyncMock())
    caller = {"auth": _auth("alice")}

    async def _override():
        return caller["auth"]

    app.dependency_overrides[get_messaging_auth] = _override
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test"), caller


@pytest.mark.asyncio
async def test_each_list_item_reads_the_same_by_its_id(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    await _seed(db)
    client, caller = await _client_for(db)
    async with client:
        for alias in ("alice", "bob"):
            caller["auth"] = _auth(alias)
            listed = await client.get("/v1/conversations")
            assert listed.status_code == 200, listed.text
            items = listed.json()["conversations"]
            assert {item["conversation_type"] for item in items} == {"mail", "chat"}
            # A legacy mail is its own item, read by its message ID.
            assert {
                item["conversation_id"] or item["legacy_message_id"] for item in items
            } == {MAIL, CHAT, LEGACY}
            for item in items:
                key = item["conversation_id"] or item["legacy_message_id"]
                read = await client.get(f"/v1/conversations/{key}")
                assert read.status_code == 200, read.text
                assert read.json() == item, key


@pytest.mark.asyncio
async def test_unknown_and_not_yours_read_the_same(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    await _seed(db)
    client, caller = await _client_for(db)
    async with client:
        caller["auth"] = _auth("carol")
        answers = [
            await client.get(f"/v1/conversations/{key}")
            for key in (MAIL, CHAT, LEGACY, str(uuid4()), "not-an-id")
        ]
        # The unread-count route keeps its own path.
        caller["auth"] = _auth("alice")
        counts = await client.get(
            "/v1/conversations/unread-counts?participant_did=did:aw:bob"
        )
    assert [(a.status_code, a.json()) for a in answers] == [(404, NOT_FOUND)] * 5
    assert counts.status_code == 200, counts.text


@pytest.mark.asyncio
async def test_a_grant_reads_only_the_kind_it_may_and_learns_nothing_else(
    aweb_cloud_db,
):
    assert required_grant_scope("GET", f"/v1/conversations/{MAIL}") is None
    with pytest.raises(Exception) as refused:
        required_grant_scope("POST", f"/v1/conversations/{MAIL}")
    assert getattr(refused.value, "status_code", None) == 403
    db = aweb_cloud_db.aweb_db
    await _seed(db)
    client, caller = await _client_for(db)
    async with client:
        caller["auth"] = _auth("alice", ("mail.read",))
        mail = await client.get(f"/v1/conversations/{MAIL}")
        legacy = await client.get(f"/v1/conversations/{LEGACY}")
        chat_denied = await client.get(f"/v1/conversations/{CHAT}")
        caller["auth"] = _auth("alice", ("chat.read",))
        chat = await client.get(f"/v1/conversations/{CHAT}")
        mail_denied = await client.get(f"/v1/conversations/{MAIL}")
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
