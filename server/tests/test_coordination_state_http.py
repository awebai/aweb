"""Coordination rules through signed HTTP/MCP and the real registry/DB/Redis."""

import json

import pytest
import pytest_asyncio

from aweb.mcp import create_mcp_app
from aweb.internal_auth import application_proxy_verification
from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app
from test_messages_http import _signed_team_headers
from awid.id_certificates import encode_id_chain_header
from messaging_actor_support import carried_agent_chain

__all__ = ["privacy_app"]


async def request_as(env, *, alias, method, path, payload=None, creator_chain=False):
    """An ordinary member request carries no chain; creator_chain carries the
    member's root-issued chain where the request is its first acceptance."""
    actor = env.actors[alias]
    body = json.dumps(payload).encode() if payload is not None else b""
    chain = (
        {
            "X-AWID-ID-Chain": encode_id_chain_header(
                await carried_agent_chain(env, actor.did)
            )
        }
        if creator_chain
        else {}
    )
    return await env.client.request(
        method,
        path,
        content=body,
        headers={
            **_signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate, body),
            **chain,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )


@pytest_asyncio.fixture
async def coordination_mcp(privacy_app):
    env = privacy_app
    for alias in env.actors:
        heartbeat = await request_as(
            env, alias=alias, method="POST", path="/v1/agents/heartbeat"
        )
        assert heartbeat.status_code == 200, heartbeat.text
    mcp = create_mcp_app(
        db_infra=env.infra,
        redis=env.redis,
        registry_client=env.app.state.awid_registry_client,
        public_origin=str(env.client.base_url).rstrip("/"),
        proxy_verification=application_proxy_verification(env.app.state),
    )
    env.app.mount("/coordination-mcp", mcp)
    await mcp.startup()
    try:
        yield env
    finally:
        await mcp.shutdown()


async def call_mcp(env, *, name, arguments=None):
    response = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/coordination-mcp/",
        payload={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


@pytest.mark.asyncio
async def test_agent_heartbeat_preserves_workspace_metadata(privacy_app):
    env = privacy_app
    metadata = await request_as(
        env,
        alias="alice",
        method="POST",
        path="/v1/workspaces/heartbeat",
        payload={
            "workspace_id": str(env.actors["alice"].workspace),
            "alias": "alice",
            "human_name": "Workspace owner",
        },
    )
    assert metadata.status_code == 200, metadata.text
    before = await env.redis.hgetall(f"presence:{env.actors['alice'].workspace}")
    assert before["human_name"] == "Workspace owner"
    assert before["program"] == "aw"
    heartbeat = await request_as(
        env, alias="alice", method="POST", path="/v1/agents/heartbeat"
    )
    assert heartbeat.status_code == 200, heartbeat.text
    after = await env.redis.hgetall(f"presence:{env.actors['alice'].workspace}")
    for field in ("human_name", "program", "repo_id", "current_branch"):
        assert after.get(field) == before.get(field), field
    assert after["last_seen"] >= before["last_seen"]


@pytest.mark.asyncio
async def test_narrow_heartbeat_refreshes_only_current_metadata_indices(privacy_app):
    from aweb.presence import update_agent_presence

    env = privacy_app
    workspace = str(env.actors["alice"].workspace)
    await update_agent_presence(
        env.redis,
        workspace_id=workspace,
        alias="alice",
        team_id=TEAM,
        repo_id="old-repo",
        current_branch="old-branch",
        ttl_seconds=30,
    )
    await update_agent_presence(
        env.redis,
        workspace_id=workspace,
        alias="alice",
        team_id=TEAM,
        repo_id="current-repo",
        current_branch="current-branch",
        ttl_seconds=30,
    )
    old_key = "idx:repo_workspaces:old-repo"
    current_key = "idx:repo_workspaces:current-repo"
    branch_key = "idx:branch_workspaces:current-repo:current-branch"
    for key in (old_key, current_key, branch_key):
        await env.redis.expire(key, 1)
    heartbeat = await request_as(
        env, alias="alice", method="POST", path="/v1/agents/heartbeat"
    )
    assert heartbeat.status_code == 200, heartbeat.text
    assert await env.redis.ttl(current_key) > 30
    assert await env.redis.ttl(branch_key) > 30
    assert await env.redis.ttl(old_key) <= 1
