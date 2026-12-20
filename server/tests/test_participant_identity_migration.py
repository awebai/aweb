"""Participant writers store the verified global identity, never a signing key."""

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from test_mcp_mail_conversation_parity import mail_server  # noqa: F401

__all__ = ["mail_server"]


async def seed_historical_mail(
    db,
    *,
    sender,
    recipient,
    conversation_id=None,
    sender_agent=None,
    recipient_agent=None,
):
    """Insert the stored shape from before native mail summaries existed."""
    mid = uuid4()
    await db.execute(
        """INSERT INTO {{tables.messages}}
        (message_id,conversation_id,from_did,to_did,from_alias,to_alias,subject,body,signed_payload,
         from_agent_id,to_agent_id)
        VALUES ($1,$2,$3,$4,'human','pilot','old title','old body','original signed bytes',$5,$6)""",
        mid,
        conversation_id,
        sender,
        recipient,
        sender_agent,
        recipient_agent,
    )
    return mid


async def seed_thread(env, kind, *, recorded=True):
    """A thread the pilot took part in with its key.

    Recorded (the default): the pilot's participant rows, chat reads and read
    receipts hold its did:aw, and current_did_key records the key it took part
    with. Otherwise they hold only the key, so the thread does not record the
    pilot's global identity. The conversation, the session and the signed
    messages keep the did:key they were written with either way.
    """
    pilot = env.pilot_stable if recorded else env.pilot_did
    pilot_key = env.pilot_did if recorded else None
    db, cid = env.db, uuid4()
    await db.execute(
        """INSERT INTO {{tables.conversations}}
        (conversation_id,conversation_type,team_id,created_by_did)
        VALUES ($1,$2,'ops:acme.com',$3)""",
        cid,
        kind,
        env.pilot_did,
    )
    old = datetime(2026, 1, 1, tzinfo=timezone.utc)
    await db.execute(
        """INSERT INTO {{tables.conversation_participants}}
        (conversation_id,did,alias,transport_hint,joined_at,agent_id,role,current_did_key)
        VALUES ($1,$2,'pilot','local',$3,$4,'initiator',$5),
               ($1,$6,'human','local',$3,$7,'participant',NULL)""",
        cid,
        pilot,
        old,
        UUID(env.pilot),
        pilot_key,
        env.human_stable,
        UUID(env.human),
    )
    messages = []
    if kind == "mail":
        mid = await seed_historical_mail(
            db,
            conversation_id=cid,
            sender=env.human_did,
            recipient=env.pilot_did,
        )
        messages.append(mid)
    else:
        await db.execute(
            "INSERT INTO {{tables.chat_sessions}} (session_id,created_by) VALUES ($1,$2)",
            cid,
            env.pilot_did,
        )
        await db.execute(
            """INSERT INTO {{tables.chat_participants}}
            (session_id,did,alias,joined_at,agent_id,left_at,current_did_key)
            VALUES ($1,$2,'pilot',$3,$4,$3,$5),($1,$6,'human',$3,$7,NULL,NULL)""",
            cid,
            pilot,
            old,
            UUID(env.pilot),
            pilot_key,
            env.human_stable,
            UUID(env.human),
        )
        for day in (1, 2):
            mid = uuid4()
            await db.execute(
                """INSERT INTO {{tables.chat_messages}}
                (message_id,session_id,from_did,from_alias,body,signed_payload,created_at)
                VALUES ($1,$2,$3,'human','old body','original signed bytes',$4)""",
                mid,
                cid,
                env.human_did,
                old + timedelta(days=day),
            )
            messages.append(mid)
        await db.execute(
            """INSERT INTO {{tables.chat_message_reads}} (session_id,did,message_id,read_at,agent_id)
            VALUES ($1,$2,$3,$4,$5)""",
            cid,
            pilot,
            messages[0],
            old + timedelta(days=3),
            UUID(env.pilot),
        )
        await db.execute(
            """INSERT INTO {{tables.chat_read_receipts}}
            (session_id,did,last_read_message_id,last_read_at,agent_id) VALUES ($1,$2,$3,$4,$5)""",
            cid,
            pilot,
            messages[1],
            old + timedelta(days=3),
            UUID(env.pilot),
        )
    return cid, messages


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind,plaintext", [("mail", False), ("mail", True), ("chat", True)]
)
@pytest.mark.parametrize("selector", ["alias", "current_key"])
async def test_released_hosted_mcp_writer_stores_global_participant_not_signing_key(
    mail_server, kind, plaintext, selector
):
    env = mail_server
    target = "human" if selector == "alias" else env.human_did
    if kind == "chat":
        await env.db.execute(
            "UPDATE {{tables.agents}} SET agent_type='agent' WHERE agent_id=$1",
            UUID(env.human),
        )
        sent = await env.mcp_call(
            "send_chat", to=target, message="new", plaintext=plaintext
        )
        cid = sent.get("session_id")
    else:
        sent = await env.mcp_mail(to=target, plaintext=plaintext)
        cid = sent.get("conversation_id")
    assert "error" not in sent, sent
    assert cid, sent
    expected = {env.pilot_stable, env.human_stable}
    assert {
        r["did"]
        for r in await env.db.fetch_all(
            "SELECT did FROM {{tables.conversation_participants}} WHERE conversation_id=$1",
            UUID(cid),
        )
    } == expected
    if kind == "chat":
        assert {
            r["did"]
            for r in await env.db.fetch_all(
                "SELECT did FROM {{tables.chat_participants}} WHERE session_id=$1",
                UUID(cid),
            )
        } == expected


@pytest.mark.asyncio
async def test_http_key_selector_stores_verified_global_participants(mail_server):
    env = mail_server
    sent = await env.human_mail(to_did=env.pilot_did)
    assert {
        r["did"]
        for r in await env.db.fetch_all(
            "SELECT did FROM {{tables.conversation_participants}} WHERE conversation_id=$1",
            UUID(sent["conversation_id"]),
        )
    } == {env.human_stable, env.pilot_stable}
