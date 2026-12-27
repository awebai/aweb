"""Presence reconciliation across the serving processes of one deployment (D3(b))."""

import asyncio
import hashlib
import json
import time
from uuid import uuid4

import pytest
import pytest_asyncio
from awid.db_config import build_database_config
from awid.ratelimit import NoOpRateLimiter
from awid.registry import RegistryClient
from pgdbm import AsyncDatabaseManager, TransactionManager
from redis.asyncio import Redis

from aweb.config import get_presence_ttl_seconds
from aweb.db import DatabaseInfra
from aweb.embedding import OutboxRecoveryOwnership
from aweb.maintenance import NativeMaintenanceError, run_native_maintenance
from aweb.presence_due import due_teams, note_presence, settle_team, take_due_team
from aweb.presence_transitions import reconcile_presence
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_coordination_state_http import request_as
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
    # An earlier test's snapshot of this team would have alice online already.
    await env.redis.delete(_snapshot_key(TEAM))
    await _send_grant_heartbeat(env, path=GrantHeartbeatRoute.AGENT)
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


@pytest_asyncio.fixture
async def due(scale_app):
    """The app over a Redis that holds no team's next look yet."""
    await scale_app.redis.delete("presence-due", "presence-due:complete")
    yield scale_app
    await scale_app.redis.delete("presence-due", "presence-due:complete")


async def _look(env):
    return await reconcile_presence(
        env.infra, env.redis, registry_client=env.app.state.awid_registry_client
    )


async def _due_at(env, team_id=TEAM):
    return await env.redis.zscore("presence-due", team_id)


@pytest.mark.asyncio
async def test_an_idle_minute_costs_the_same_with_10_and_with_500_teams(
    due, monkeypatch
):
    env = due
    asked = []
    for owner in (AsyncDatabaseManager, TransactionManager):
        for name in ("execute", "fetch_all", "fetch_one", "fetch_value"):
            read = getattr(owner, name)

            def counted(self, query, *args, _read=read, **kwargs):
                asked.append(query)
                return _read(self, query, *args, **kwargs)

            monkeypatch.setattr(owner, name, counted)
    command = Redis.execute_command

    def counted_command(self, *args, **kwargs):
        asked.append(args[0])
        return command(self, *args, **kwargs)

    monkeypatch.setattr(Redis, "execute_command", counted_command)

    async def tick():
        result = await run_native_maintenance(
            db_infra=env.infra,
            redis=env.redis,
            registry_client=env.app.state.awid_registry_client,
            on_mutation=None,
            interval_seconds=0.001,
        )
        assert result.presence is not None
        return result.presence

    async def idle_minute(teams):
        have = await env.db.fetch_value("SELECT count(*) FROM {{tables.teams}}")
        await env.db.execute(
            """
            INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
            SELECT 'empty-' || n || ':idle.test', 'idle.test', 'empty-' || n, 'did:key:none'
            FROM generate_series($1::int, $2::int) AS n
            """,
            have + 1,
            teams,
        )
        # A Redis that lost its data: every team is looked at once.
        await env.redis.delete("presence-due", "presence-due:complete")
        assert (await tick()).teams_observed == teams
        asked.clear()
        assert [(await tick()).teams_observed for _ in range(4)] == [0] * 4
        return len(asked)

    few = await idle_minute(10)
    many = await idle_minute(500)
    print(f"an idle minute: {few} queries and commands with 10 teams, {many} with 500")
    assert few == many


@pytest.mark.asyncio
async def test_a_team_is_looked_at_when_its_time_ends_and_not_at_a_heartbeat(due):
    env = due
    await env.redis.delete(_snapshot_key(TEAM))
    try:
        for alias in env.actors:
            await request_as(
                env, alias=alias, method="POST", path="/v1/agents/heartbeat"
            )
        assert (await _look(env)).events_published == len(env.actors)
        at = await _due_at(env)
        assert time.time() + 200 < at <= time.time() + 301
        # An agent that is online already changes nothing.
        await request_as(env, alias="alice", method="POST", path="/v1/agents/heartbeat")
        assert await _due_at(env) == at
        assert (await _look(env)).teams_observed == 0

        # Everybody has been silent for longer than the window, and its time comes.
        await env.db.execute(
            "UPDATE {{tables.workspaces}} SET last_seen_at = NOW() - INTERVAL '2 hours'"
        )
        for actor in env.actors.values():
            await env.redis.delete(f"presence:{actor.workspace}")
        await env.redis.zadd("presence-due", {TEAM: time.time() - 1})
        assert (await _look(env)).events_published == len(env.actors)
        assert await _due_at(env) is None
        # And who comes back is seen at the next look.
        await request_as(env, alias="alice", method="POST", path="/v1/agents/heartbeat")
        assert (await _look(env)).events_published == 1
    finally:
        await env.redis.delete(_snapshot_key(TEAM))


@pytest.mark.asyncio
async def test_the_next_look_is_when_the_first_of_the_online_falls_silent(due):
    env = due
    await env.db.execute(
        "UPDATE {{tables.workspaces}} SET last_seen_at = NOW()"
        " - make_interval(secs => $1::double precision)",
        float(get_presence_ttl_seconds() - 100),
    )
    for actor in env.actors.values():
        await env.redis.delete(f"presence:{actor.workspace}")
    try:
        await _look(env)
        assert time.time() + 80 < await _due_at(env) <= time.time() + 102
    finally:
        await env.redis.delete(_snapshot_key(TEAM))


@pytest.mark.asyncio
async def test_who_comes_during_a_look_is_not_lost(due):
    env = due
    await env.redis.set(
        _snapshot_key(TEAM),
        json.dumps(
            {"observed_at": "2026-01-01T00:00:00+00:00", "online_aliases": ["alice"]}
        ),
    )
    try:
        # Also one that the snapshot still has: the look may have read its
        # activity before this one was written.
        for alias in ("newcomer", "alice", ""):
            await env.redis.zadd("presence-due", {TEAM: 1})
            taken = await take_due_team(env.redis, TEAM)
            assert taken is not None
            assert await take_due_team(env.redis, TEAM) is None
            await note_presence(env.redis, team_id=TEAM, alias=alias)
            await settle_team(env.redis, TEAM, taken=taken, look_at=None)
            assert TEAM in await due_teams(env.redis), alias
    finally:
        await env.redis.delete(_snapshot_key(TEAM))


@pytest.mark.asyncio
async def test_a_removed_workspace_makes_its_team_due(due):
    env = due
    await _look(env)
    assert TEAM not in await due_teams(env.redis)
    removed = await request_as(
        env,
        alias="alice",
        method="DELETE",
        path=f"/v1/workspaces/{env.actors['alice'].workspace}",
    )
    assert removed.status_code == 200, removed.text
    assert TEAM in await due_teams(env.redis)
    await env.redis.delete(_snapshot_key(TEAM))


@pytest.mark.asyncio
async def test_a_revoked_grant_makes_its_team_due(due):
    env = due
    grant = await _send_grant_heartbeat(env, path=GrantHeartbeatRoute.AGENT)
    await _look(env)
    assert TEAM not in await due_teams(env.redis)
    revoked = await request_as(
        env, alias="alice", method="POST", path=f"/v1/identity-grants/{grant}/revoke"
    )
    assert revoked.status_code == 200, revoked.text
    assert TEAM in await due_teams(env.redis)
    await env.redis.delete(_snapshot_key(TEAM))


@pytest.mark.asyncio
async def test_a_tick_deletes_expired_grant_liveness_and_a_heartbeat_does_not(due):
    env = due
    old, new = [
        await _send_grant_heartbeat(env, path=path)
        for path in (GrantHeartbeatRoute.AGENT, GrantHeartbeatRoute.WORKSPACE)
    ]
    await env.db.execute(
        "UPDATE {{tables.identity_grant_liveness}} SET last_seen_at = NOW() - INTERVAL"
        " '2 hours', expires_at = NOW() - INTERVAL '1 hour' WHERE grant_id = $1",
        old,
    )

    async def kept():
        rows = await env.db.fetch_all(
            "SELECT grant_id FROM {{tables.identity_grant_liveness}}"
        )
        return {row["grant_id"] for row in rows}

    latest = await _send_grant_heartbeat(env, path=GrantHeartbeatRoute.AGENT)
    assert await kept() == {old, new, latest}
    await run_native_maintenance(
        db_infra=env.infra,
        redis=env.redis,
        registry_client=env.app.state.awid_registry_client,
        on_mutation=None,
    )
    assert await kept() == {new, latest}
    await env.redis.delete(_snapshot_key(TEAM))
