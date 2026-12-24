"""Presence reconciliation across the serving processes of one deployment (D3(b))."""

import asyncio
import hashlib
import json
from uuid import uuid4

import pytest
import pytest_asyncio
from awid.db_config import build_database_config
from awid.ratelimit import NoOpRateLimiter
from awid.registry import RegistryClient
from pgdbm import AsyncDatabaseManager

from aweb.db import DatabaseInfra
from aweb.embedding import OutboxRecoveryOwnership
from aweb.maintenance import NativeMaintenanceError, run_native_maintenance
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import TEAM, privacy_stack
from test_send_evidence_before_locks import (
    SERVICE_TOKEN,
    HeldRevocationRead,
    eventually,
)
from test_workspace_liveness_http import GrantHeartbeatRoute, _send_grant_heartbeat


@pytest_asyncio.fixture
async def scale_app(shared_test_pool, monkeypatch):
    # HOST scheduling: the test calls the maintenance operation itself, with no
    # second timer. The registry's per-IP limits (10 teams an hour) are not under
    # test, and the idle teams plus the fixture's own exceed them.
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        outbox_recovery=OutboxRecoveryOwnership.HOST,
        registry_rate_limiter=NoOpRateLimiter(),
    ) as env:
        yield env


async def _admit_idle_teams(env, count, *, domain):
    """Teams with one connected member each, built by registry writes and signed connect."""
    team_ids = []
    for _ in range(count):
        team_id = f"idle-{uuid4().hex[:12]}:{domain}"
        await register_messaging_team(env, team_id=team_id)
        await admit_messaging_actor(env, alias="idle", team_id=team_id)
        team_ids.append(team_id)
    return team_ids


def _snapshot_key(team_id):
    return "presence-transitions:" + hashlib.sha256(team_id.encode()).hexdigest()


@pytest.mark.asyncio
async def test_one_process_reconciles_presence_per_interval(scale_app):
    """Processes sharing one deployment's database and Redis reconcile presence once a tick."""
    env = scale_app
    await _admit_idle_teams(env, 10, domain=f"presence-{uuid4().hex[:12]}.test")
    results = await asyncio.gather(
        *(
            run_native_maintenance(
                db_infra=env.infra,
                redis=env.redis,
                registry_client=env.app.state.awid_registry_client,
                on_mutation=None,
            )
            for _ in range(3)
        )
    )
    reconciled = [result.presence for result in results if result.presence is not None]
    assert len(reconciled) == 1, reconciled


@pytest.mark.asyncio
async def test_an_on_time_tick_reconciles_presence_again(scale_app):
    """A fixed-rate scheduler's next tick, on time or a little early, still reconciles."""
    env = scale_app
    await _admit_idle_teams(env, 1, domain=f"presence-{uuid4().hex[:12]}.test")
    interval = 2.0

    async def tick():
        return await run_native_maintenance(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            on_mutation=None,
            interval_seconds=interval,
        )

    assert (await tick()).presence is not None

    async def cadence_elapsed():
        return await env.db.fetch_value(
            "SELECT expires_at <= clock_timestamp() FROM {{tables.maintenance_leases}} WHERE name=$1",
            "presence_reconciliation",
        )

    assert await eventually(cadence_elapsed, seconds=interval + 5)
    assert (await tick()).presence is not None


def _held_registry(env):
    held = HeldRevocationRead(env.registry.transport)
    held.armed = True
    registry = RegistryClient(
        registry_url="http://registry.test",
        transport=held,
        service_token=SERVICE_TOKEN,
        domain_verifier=env.registry.namespace_authority,
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )
    return held, registry


@pytest.mark.asyncio
async def test_blocked_presence_registry_read_releases_pool_and_advisory_lock(
    scale_app,
    shared_test_database,
):
    env = scale_app
    await _send_grant_heartbeat(env, path=GrantHeartbeatRoute.AGENT)
    pool = await AsyncDatabaseManager.create_shared_pool(
        build_database_config(
            connection_string=shared_test_database.config.get_dsn(),
            min_connections=1,
            max_connections=1,
        )
    )
    held, registry = _held_registry(env)
    try:
        infra = DatabaseInfra()
        await infra.initialize(shared_pool=pool, run_migrations=False)
        sweep = asyncio.create_task(
            run_native_maintenance(
                db_infra=infra,
                redis=env.redis,
                registry_client=registry,
                on_mutation=None,
            )
        )
        try:
            release = await held.next_read(sweep)
            assert release is not None, "presence sweep did not need its grant registry"
            async with asyncio.timeout(5):
                async with infra.get_manager("aweb").transaction() as probe:
                    assert await probe.fetch_value(
                        "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))",
                        "aweb.maintenance.presence_reconciliation",
                    )
            held.armed = False
            release.set()
            assert (await asyncio.wait_for(sweep, timeout=10)).presence is not None
        finally:
            if not sweep.done():
                sweep.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await sweep
    finally:
        await registry.aclose()
        await pool.close()


@pytest.mark.asyncio
async def test_presence_maintenance_progresses_on_a_one_connection_pool(
    scale_app, shared_test_database
):
    """A host may lend a pool of one connection; the stage still reconciles."""
    env = scale_app
    await _admit_idle_teams(env, 1, domain=f"presence-{uuid4().hex[:12]}.test")
    pool = await AsyncDatabaseManager.create_shared_pool(
        build_database_config(
            connection_string=shared_test_database.config.get_dsn(),
            min_connections=1,
            max_connections=1,
        )
    )
    try:
        infra = DatabaseInfra()
        await infra.initialize(shared_pool=pool, run_migrations=False)
        result = await asyncio.wait_for(
            run_native_maintenance(
                db_infra=infra,
                redis=env.redis,
                registry_client=env.app.state.awid_registry_client,
                on_mutation=None,
            ),
            timeout=10,
        )
        assert result.presence is not None
    finally:
        await pool.close()


@pytest.mark.asyncio
async def test_next_tick_recovers_presence_after_the_claimant_is_cancelled(scale_app):
    env = scale_app
    await _send_grant_heartbeat(env, path=GrantHeartbeatRoute.AGENT)
    await env.redis.delete(_snapshot_key(TEAM))
    held, registry = _held_registry(env)
    interval = 2.0

    async def tick(registry_client):
        return await run_native_maintenance(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=registry_client,
            on_mutation=None,
            interval_seconds=interval,
        )

    sweep = asyncio.create_task(tick(registry))
    try:
        assert await held.next_read(sweep) is not None
        sweep.cancel()
        with pytest.raises(asyncio.CancelledError):
            await sweep
    finally:
        if not sweep.done():
            sweep.cancel()
            with pytest.raises(asyncio.CancelledError):
                await sweep
        await registry.aclose()

    db = env.infra.get_manager("aweb")
    assert (
        await db.fetch_value(
            "SELECT expires_at FROM {{tables.maintenance_leases}} WHERE name=$1",
            "presence_reconciliation",
        )
        is not None
    )
    assert await env.redis.get(_snapshot_key(TEAM)) is None

    async def period_ended():
        return await db.fetch_value(
            "SELECT expires_at <= clock_timestamp() FROM {{tables.maintenance_leases}} WHERE name=$1",
            "presence_reconciliation",
        )

    try:
        assert await eventually(period_ended, seconds=interval + 5)
        assert (await tick(env.app.state.awid_registry_client)).presence is not None
        snapshot = json.loads(await env.redis.get(_snapshot_key(TEAM)))
        assert "alice" in snapshot["online_aliases"]
    finally:
        await env.redis.delete(_snapshot_key(TEAM))


@pytest.mark.asyncio
async def test_a_partly_failed_sweep_spends_its_interval(scale_app):
    """One team's failure is reported, and the stage still waits for its next interval."""
    env = scale_app
    broken, healthy = await _admit_idle_teams(
        env, 2, domain=f"presence-{uuid4().hex[:12]}.test"
    )

    async def tick():
        return await run_native_maintenance(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            on_mutation=None,
            interval_seconds=30,
        )

    await env.redis.set(_snapshot_key(broken), "{broken")
    try:
        with pytest.raises(NativeMaintenanceError) as failed:
            await tick()
        assert [failure.stage.value for failure in failed.value.failures] == [
            "presence_reconciliation"
        ]
        observed = json.loads(await env.redis.get(_snapshot_key(healthy)))
        assert (await tick()).presence is None
        assert json.loads(await env.redis.get(_snapshot_key(healthy))) == observed
    finally:
        await env.redis.delete(_snapshot_key(broken), _snapshot_key(healthy))
