"""Presence reconciliation across the serving processes of one deployment (D3(b))."""

import asyncio
from uuid import uuid4

import pytest
import pytest_asyncio
from awid.ratelimit import NoOpRateLimiter

from aweb.embedding import OutboxRecoveryOwnership
from aweb.maintenance import run_native_maintenance
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import privacy_stack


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
    for _ in range(count):
        team_id = f"idle-{uuid4().hex[:12]}:{domain}"
        await register_messaging_team(env, team_id=team_id)
        await admit_messaging_actor(env, alias="idle", team_id=team_id)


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
