"""Lifecycle cleanup never holds its target locks while it reads the network.

Peer cleanup locks its targets and refuses a workspace whose activity is newer
than the cutoff (docs/aweb-sot.md:1199-1217). That activity includes Redis
presence and grant heartbeats whose issuing certificate's standing comes from
the registry; both are read once per request before the transaction, the same
mechanism native sends use (aweb-aegq.2.4).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import asyncpg
import pytest
from awid.registry import RegistryClient
from pgdbm.errors import QueryError

import aweb.workspace_activity as workspace_activity
from aweb.lifecycle import (
    AgentDisposition,
    LifecycleActor,
    LifecycleCascadeRequest,
    apply_lifecycle_cascade,
)
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_send_evidence_before_locks import (
    SERVICE_TOKEN,
    HeldRevocationRead,
    eventually,
)
from test_workspace_liveness_http import GrantHeartbeatRoute, _send_grant_heartbeat

__all__ = ["privacy_app"]


class HeldRead(StrEnum):
    REGISTRY = "registry"
    REDIS = "redis"


@pytest.mark.asyncio
@pytest.mark.parametrize("held_read", list(HeldRead))
async def test_peer_cleanup_waiting_on_the_network_holds_no_transaction(
    privacy_app, monkeypatch, held_read
):
    env = privacy_app
    actor = env.actors["alice"]
    # A live grant heartbeat: its issuer's standing decides whether it counts.
    await _send_grant_heartbeat(env, path=GrantHeartbeatRoute.AGENT)
    held = HeldRevocationRead(env.registry.transport)
    registry = RegistryClient(
        registry_url="http://registry.test",
        transport=held,
        service_token=SERVICE_TOKEN,
        domain_verifier=env.registry.namespace_authority,
    )
    if held_read is HeldRead.REGISTRY:
        held.armed = True
    else:
        read_presence = workspace_activity.list_agent_presences_by_workspace_ids

        async def held_presence(*args, **kwargs):
            release = asyncio.Event()
            await held.waiting.put(release)
            await release.wait()
            return await read_presence(*args, **kwargs)

        monkeypatch.setattr(
            workspace_activity, "list_agent_presences_by_workspace_ids", held_presence
        )
    request = LifecycleCascadeRequest(
        operation="delete_local_workspace",
        actor=LifecycleActor(
            actor_id=str(env.actors["bob"].id),
            actor_type="agent",
            authority="team_identity",
        ),
        team_id=TEAM,
        target_agent_id=str(actor.id),
        target_workspace_ids=(str(actor.workspace),),
        require_identity_scope="local",
        stale_before=datetime.now(UTC) - timedelta(minutes=30),
        agent_disposition=AgentDisposition.DELETED,
    )
    cleaning = asyncio.create_task(
        apply_lifecycle_cascade(env.db, env.redis, request, registry_client=registry)
    )

    async def target_unlocked() -> bool:
        # The cleanup locks its target workspace rows FOR UPDATE. Probing that
        # exact row, rather than every backend of the database, cannot be
        # tripped by another test's work.
        try:
            await env.db.fetch_value(
                "SELECT 1 FROM {{tables.workspaces}} WHERE workspace_id=$1 "
                "FOR UPDATE NOWAIT",
                actor.workspace,
            )
        except QueryError as exc:
            if isinstance(exc.__cause__, asyncpg.LockNotAvailableError):
                return False
            raise
        return True

    held_reads = 0
    try:
        while (release := await held.next_read(cleaning)) is not None:
            held_reads += 1
            try:
                # While the read waits, the cleanup targets are not locked.
                assert await eventually(target_unlocked)
            finally:
                release.set()
        assert held_reads >= 1
        result = await cleaning
    finally:
        await registry.aclose()
    # The live grant still protects the workspace, decided under the locks.
    assert [error.code for error in result.errors] == ["local_workspace_still_active"]
