"""Participant writers store the verified global identity, never a signing key."""

from uuid import UUID

import pytest

from test_mcp_mail_conversation_parity import mail_server  # noqa: F401

__all__ = ["mail_server"]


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
