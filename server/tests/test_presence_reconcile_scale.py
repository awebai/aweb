"""Presence reconciliation across the serving processes of one deployment (D3(b))."""

import asyncio
import hashlib
import json
from uuid import uuid4

import pytest
import pytest_asyncio
from awid.db_config import build_database_config
from awid.ratelimit import NoOpRateLimiter
from pgdbm import AsyncDatabaseManager

from aweb.db import DatabaseInfra
from aweb.embedding import OutboxRecoveryOwnership
from aweb.maintenance import NativeMaintenanceError, run_native_maintenance
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import privacy_stack
from awid.identity_observation import IdentityKind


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
        admit_members=True,
    ) as env:
        yield env


async def _admit_idle_teams(env, count, *, domain):
    """Teams with one connected member each, built by registry writes and signed connect."""
    team_ids = []
    for _ in range(count):
        team_id = f"idle-{uuid4().hex[:12]}:{domain}"
        await register_messaging_team(env, team_id=team_id)
        await admit_messaging_actor(
            env, alias="idle", team_id=team_id, kind=IdentityKind.AGENT
        )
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
    await asyncio.sleep(interval * 0.95)
    assert (await tick()).presence is not None


@pytest.mark.asyncio
async def test_a_tick_does_not_start_a_walk_while_another_is_running(scale_app):
    """A sweep that outlasts its interval keeps the stage; the next tick does not walk."""
    env = scale_app
    await _admit_idle_teams(env, 1, domain=f"presence-{uuid4().hex[:12]}.test")
    interval = 0.5

    async def tick():
        return await run_native_maintenance(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            on_mutation=None,
            interval_seconds=interval,
        )

    async with env.infra.get_manager("aweb").transaction() as blocker:
        # Hold the first sweep at its team scan past the end of its interval.
        await blocker.execute("LOCK TABLE {{tables.teams}} IN ACCESS EXCLUSIVE MODE")
        first = asyncio.create_task(tick())
        await asyncio.sleep(interval * 2)
        assert not first.done()
        second = await asyncio.wait_for(tick(), timeout=5)
        assert second.presence is None
        assert not first.done()
    assert (await asyncio.wait_for(first, timeout=10)).presence is not None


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


_PENDING_TEAM_SCANS = """
    SELECT count(*) FROM pg_locks
    WHERE NOT granted AND relation = '{{tables.teams}}'::regclass
"""


@pytest.mark.asyncio
async def test_losing_the_stage_stops_the_old_sweep(scale_app):
    """When the owner's connection is lost, its sweep stops; only the next owner walks."""
    env = scale_app
    await _admit_idle_teams(env, 1, domain=f"presence-{uuid4().hex[:12]}.test")
    db = env.infra.get_manager("aweb")
    interval = 0.5

    async def tick():
        return await run_native_maintenance(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            on_mutation=None,
            interval_seconds=interval,
        )

    async with db.transaction() as blocker:
        await blocker.execute("LOCK TABLE {{tables.teams}} IN ACCESS EXCLUSIVE MODE")
        first = asyncio.create_task(tick())
        async with asyncio.timeout(5):
            while await db.fetch_value(_PENDING_TEAM_SCANS) < 1:
                await asyncio.sleep(0.05)
        owner = await db.fetch_value(
            """
            SELECT pid FROM pg_locks
            WHERE locktype = 'advisory' AND granted
              AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
            """
        )
        assert owner is not None
        assert await db.fetch_value("SELECT pg_terminate_backend($1)", owner)
        await asyncio.sleep(interval)
        second = asyncio.create_task(tick())
        await asyncio.sleep(interval)
        assert await db.fetch_value(_PENDING_TEAM_SCANS) == 1
    with pytest.raises(NativeMaintenanceError):
        await asyncio.wait_for(first, timeout=10)
    assert (await asyncio.wait_for(second, timeout=10)).presence is not None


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
