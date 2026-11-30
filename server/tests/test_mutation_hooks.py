from __future__ import annotations

from uuid import uuid4

import pytest

import aweb.mutation_hooks as mutation_hooks
import test_mcp_mutation_hook_parity as mutation_fixtures
from aweb.events import (
    ChatMessageEvent,
    MessageDeliveredEvent,
)


mutation_server = mutation_fixtures.server
MUTATION_TEAM = mutation_fixtures.TEAM


class _DbShim:
    def __init__(self, aweb_db) -> None:
        self._db = aweb_db

    def get_manager(self, name: str = "aweb"):
        return self._db


@pytest.mark.asyncio
async def test_mutation_handler_backfills_from_did_aw_from_agent_id(
    aweb_cloud_db, monkeypatch
):
    agent_id = uuid4()
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ('backend:acme.com', 'acme.com', 'backend', 'did:key:z6Mkteam')
        """
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, did_aw, alias, identity_scope, inbound_mode)
        VALUES ($1, 'backend:acme.com', 'did:key:z6Mkalice', 'did:aw:alice', 'alice', 'global', 'open')
        """,
        agent_id,
    )

    await aweb_cloud_db.aweb_db.execute(
        "UPDATE {{tables.agents}} SET did_aw_verified_key=did_key WHERE agent_id=$1",
        agent_id,
    )
    seen: dict[str, str] = {}

    def _capture_translate(event_type: str, ctx: dict):
        seen["event_type"] = event_type
        seen["from_did_aw"] = str(ctx.get("from_did_aw") or "")
        return None

    monkeypatch.setattr(mutation_hooks, "_translate", _capture_translate)
    monkeypatch.setattr(
        mutation_hooks, "_translate_team_event", lambda event_type, ctx: None
    )

    handler = mutation_hooks.create_mutation_handler(
        redis=None, db_infra=_DbShim(aweb_cloud_db.aweb_db)
    )
    await handler(
        "message.sent",
        {
            "team_id": "backend:acme.com",
            "from_agent_id": str(agent_id),
            "to_agent_id": str(uuid4()),
            "message_id": str(uuid4()),
            "subject": "hello",
        },
    )

    assert seen["event_type"] == "message.sent"
    assert seen["from_did_aw"] == "did:aw:alice"


def test_translate_redacts_encrypted_mail_subjects():
    delivered = mutation_hooks._translate(
        "message.sent",
        {
            "to_agent_id": str(uuid4()),
            "from_agent_id": str(uuid4()),
            "message_id": str(uuid4()),
            "subject": "secret subject",
            "content_mode": "encrypted_v2",
        },
    )
    assert isinstance(delivered, MessageDeliveredEvent)
    assert delivered.subject == ""
    assert delivered.encrypted is True
    assert delivered.content_mode == "encrypted_v2"

    team_event = mutation_hooks._translate_team_event(
        "message.sent",
        {
            "team_id": "backend:acme.com",
            "from_alias": "alice",
            "to_alias": "bob",
            "message_id": str(uuid4()),
            "subject": "secret subject",
            "content_mode": "encrypted_v2",
        },
    )
    assert team_event is None


@pytest.mark.asyncio
async def test_a_chat_event_uses_the_aliases_and_preview_its_sender_supplied(
    aweb_cloud_db, monkeypatch
):
    import asyncpg.connection

    published: list[object] = []

    async def _capture_publish(_redis, event):
        published.append(event)
        return 1

    monkeypatch.setattr(mutation_hooks, "publish_event", _capture_publish)
    chat_reads: list[str] = []
    execute = asyncpg.connection.Connection._execute

    async def observed(connection, query, *args, **kwargs):
        if "chat_participants" in query or "chat_messages" in query:
            chat_reads.append(query)
        return await execute(connection, query, *args, **kwargs)

    monkeypatch.setattr(asyncpg.connection.Connection, "_execute", observed)
    import os

    from redis.asyncio import Redis

    async with Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    ) as redis:
        handler = mutation_hooks.create_mutation_handler(
            redis=redis, db_infra=_DbShim(aweb_cloud_db.aweb_db)
        )
        await _send_supplied_chat_event(handler)

    chat_events = [event for event in published if isinstance(event, ChatMessageEvent)]
    assert len(chat_events) == 1
    assert chat_events[0].to_aliases == ["bob"]
    assert chat_events[0].preview == "hello bob"
    assert chat_reads == []


@pytest.mark.asyncio
@pytest.mark.parametrize("same_workspace", [False, True])
async def test_mail_event_batches_presence_without_shifting_missing_hashes(
    mutation_server, monkeypatch, same_workspace
):
    from aweb.presence import clear_workspace_presence, update_agent_presence
    from redis.asyncio.client import Pipeline

    redis = mutation_server.redis
    recipient = str(uuid4())
    sender = recipient if same_workspace else str(uuid4())
    await update_agent_presence(
        redis, workspace_id=recipient, alias="recipient", team_id=MUTATION_TEAM
    )
    batches = []
    original = Pipeline.execute

    async def observe(pipeline, *args, **kwargs):
        keys = [
            commands[1]
            for commands, _ in pipeline.command_stack
            if commands[0] == "HGETALL"
        ]
        if keys:
            batches.append(keys)
        return await original(pipeline, *args, **kwargs)

    monkeypatch.setattr(Pipeline, "execute", observe)
    event = MessageDeliveredEvent(workspace_id=recipient, from_workspace=sender)
    try:
        await mutation_hooks._enrich(event, redis, _DbShim(mutation_server.db), {})
        expected_keys = list(
            dict.fromkeys((f"presence:{sender}", f"presence:{recipient}"))
        )
        assert batches == [expected_keys]
        assert event.from_alias == ("recipient" if same_workspace else "")
        assert event.to_alias == "recipient"
    finally:
        await clear_workspace_presence(redis, [recipient])


async def _send_supplied_chat_event(handler):
    await handler(
        "chat.message_sent",
        {
            "team_id": "backend:acme.com",
            "session_id": str(uuid4()),
            "message_id": str(uuid4()),
            "from_agent_id": str(uuid4()),
            "from_alias": "alice",
            "to_aliases": ["bob"],
            "preview": "hello bob",
        },
    )
