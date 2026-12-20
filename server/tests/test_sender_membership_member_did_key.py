"""sender_membership carries the member row's current did:key, only while active.

A reader verifies a same-team local sender from this projection instead of
reading the roster (aweb-aegq.3.1); the current key is what refuses mail
signed before a replace-key. The value comes from the agent row read with the
projection, never from the message.
"""

import json

import pytest

from aweb.mcp.server import create_mcp_app
from test_dashboard_privacy import TEAM, privacy_app as privacy_app
from test_delivery_contract_regressions import _self_delete_workspace, _send
from test_messages_http import _signed_team_headers

__all__ = ["privacy_app"]


async def _inbox_membership(env, reader):
    inbox = await env.client.get(
        "/v1/messages/inbox",
        headers=_signed_team_headers(reader.sk, reader.did, TEAM, reader.certificate),
    )
    assert inbox.status_code == 200, inbox.text
    return inbox.json()["messages"][0]["sender_membership"]


async def _mcp_membership(env, reader):
    mcp = create_mcp_app(
        db_infra=env.infra,
        redis=env.redis,
        registry_client=env.app.state.awid_registry_client,
        public_origin=str(env.client.base_url).rstrip("/"),
    )
    env.app.mount("/member-key-mcp", mcp)
    await mcp.startup()
    try:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "check_mail", "arguments": {}},
            }
        ).encode()
        response = await env.client.post(
            "/member-key-mcp/",
            content=body,
            headers={
                **_signed_team_headers(
                    reader.sk, reader.did, TEAM, reader.certificate, body
                ),
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
        )
        assert response.status_code == 200, response.text
        tool = response.json()["result"]
        assert not tool.get("isError"), tool
        return json.loads(tool["content"][0]["text"])["messages"][0][
            "sender_membership"
        ]
    finally:
        await mcp.shutdown()


@pytest.mark.asyncio
async def test_an_active_sender_carries_its_current_key(privacy_app):
    env = privacy_app
    alice, bob = env.actors["alice"], env.actors["bob"]
    sent = await _send(env, {"to_alias": "bob", "body": "from a current member"})
    assert sent.status_code == 200, sent.text

    membership = await _inbox_membership(env, bob)
    assert membership["state"] == "active"
    assert membership["member_did_key"] == alice.did
    assert membership["member_alias"] == "alice"
    assert await _mcp_membership(env, bob) == membership


@pytest.mark.asyncio
async def test_a_removed_sender_carries_no_key(privacy_app):
    env = privacy_app
    bob = env.actors["bob"]
    sent = await _send(env, {"to_alias": "bob", "body": "before sender retirement"})
    assert sent.status_code == 200, sent.text
    await _self_delete_workspace(env, env.actors["alice"])

    membership = await _inbox_membership(env, bob)
    assert membership["state"] == "inactive"
    assert membership["member_did_key"] is None
    assert membership["member_alias"] is None
    assert await _mcp_membership(env, bob) == membership
