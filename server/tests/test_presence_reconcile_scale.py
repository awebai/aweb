"""What one presence reconcile tick costs as the number of teams grows (D3(b))."""

import asyncio
from uuid import uuid4

import pytest
import pytest_asyncio
from awid.ratelimit import NoOpRateLimiter

from aweb.embedding import OutboxRecoveryOwnership
from aweb.maintenance import run_native_maintenance
from aweb.presence_transitions import reconcile_presence
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import privacy_stack


@pytest_asyncio.fixture
async def scale_app(shared_test_pool, monkeypatch):
    # HOST scheduling: the test calls the maintenance operation itself, with no
    # second timer. The registry's per-IP limits (10 teams an hour) are not under
    # test, and a hundred teams need more admissions than they allow.
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        outbox_recovery=OutboxRecoveryOwnership.HOST,
        registry_rate_limiter=NoOpRateLimiter(),
    ) as env:
        yield env


_STATEMENT_METHODS = frozenset(
    {"fetch_all", "fetch_one", "fetch_value", "execute", "executemany"}
)


class _StatementCountingManager:
    """The real aweb manager, counting each statement it sends to Postgres."""

    def __init__(self, manager):
        self._manager = manager
        self.statements = 0

    def __getattr__(self, name):
        value = getattr(self._manager, name)
        if name not in _STATEMENT_METHODS:
            return value

        async def counted(*args, **kwargs):
            self.statements += 1
            return await value(*args, **kwargs)

        return counted


class _StatementCountingInfra:
    def __init__(self, infra):
        self.manager = _StatementCountingManager(infra.get_manager("aweb"))

    def get_manager(self, name="aweb"):
        assert name == "aweb"
        return self.manager


async def _admit_idle_teams(env, count, *, domain):
    """Teams with one connected member each, built by registry writes and signed connect."""
    for _ in range(count):
        team_id = f"idle-{uuid4().hex[:12]}:{domain}"
        await register_messaging_team(env, team_id=team_id)
        await admit_messaging_actor(env, alias="idle", team_id=team_id)


async def _unchanged_tick_statements(env):
    registry = env.app.state.awid_registry_client
    # Absorb the transitions of the teams just admitted; the next tick is idle.
    await reconcile_presence(env.infra, env.redis, registry_client=registry)
    counting = _StatementCountingInfra(env.infra)
    result = await reconcile_presence(counting, env.redis, registry_client=registry)
    assert result.events_published == 0
    return counting.manager.statements


@pytest.mark.asyncio
async def test_an_unchanged_reconcile_tick_does_no_work_per_team(scale_app):
    """With presence unchanged, one tick's statements do not grow with the team count."""
    env = scale_app
    domain = f"presence-{uuid4().hex[:12]}.test"
    await _admit_idle_teams(env, 10, domain=domain)
    at_ten = await _unchanged_tick_statements(env)
    await _admit_idle_teams(env, 90, domain=domain)
    at_hundred = await _unchanged_tick_statements(env)
    assert at_hundred == at_ten, {"teams_10": at_ten, "teams_100": at_hundred}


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
