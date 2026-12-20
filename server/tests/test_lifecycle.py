from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import os

import pytest
import pytest_asyncio
from redis.asyncio import Redis

from aweb.connection_scope import DatabaseManager, connection_scope
from aweb.messaging.waiting import get_waiting_agents, register_waiting

import aweb.lifecycle as lifecycle
from aweb.lifecycle import (
    LifecycleActor,
    LifecycleCascadeRequest,
    apply_lifecycle_cascade,
)
from member_rows import member_name_prefix
from tests.outbox_lease_clock import outbox_lease_clock


async def _seed_workspace(aweb_db, *, identity_scope: str = "local"):
    team_id = "backend:acme.com"
    agent_id = uuid4()
    workspace_id = uuid4()
    await aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'backend', 'did:key:z6Mkteam')
        """,
        team_id,
    )
    await aweb_db.execute(
        """
        INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, alias, identity_scope, inbound_mode, name_prefix)
        VALUES ($1, $2, 'did:key:z6Mkalice', 'alice', $3, 'open', $4)
        """,
        agent_id,
        team_id,
        identity_scope,
        member_name_prefix("alice"),
    )
    await aweb_db.execute(
        """
        INSERT INTO {{tables.workspaces}} (
            workspace_id, team_id, agent_id, alias, human_name,
            workspace_type, last_seen_at, name_prefix
        )
        VALUES ($1, $2, $3, 'alice', 'Alice', 'manual', $4, $5)
        """,
        workspace_id,
        team_id,
        agent_id,
        datetime.now(timezone.utc) - timedelta(hours=1),
        member_name_prefix("alice"),
    )
    return team_id, agent_id, workspace_id


@pytest_asyncio.fixture
async def lifecycle_redis():
    """Use the isolated gate Redis; never flush keys owned by another test."""
    async with Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis:
        await redis.ping()
        yield redis


async def _seed_waiting_chat(aweb_db, *, team_id: str, agent_id):
    session_id = uuid4()
    did = "did:key:z6Mkalice"
    await aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (
            session_id, team_id, created_by, wait_seconds, wait_started_at,
            wait_started_by
        )
        VALUES ($1, $2, $3, 60, NOW(), $4)
        """,
        session_id,
        team_id,
        did,
        agent_id,
    )
    await aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias)
        VALUES ($1, $2, $3, 'alice')
        """,
        session_id,
        did,
        agent_id,
    )
    return session_id, did


def _request(
    *, team_id: str, agent_id, workspace_id, dry_run: bool = False
) -> LifecycleCascadeRequest:
    return LifecycleCascadeRequest(
        operation="delete_local_workspace",
        actor=LifecycleActor(
            actor_id=str(agent_id),
            actor_type="agent",
            authority="test",
        ),
        team_id=team_id,
        target_agent_id=str(agent_id),
        target_workspace_ids=(str(workspace_id),),
        workspace_scope="explicit",
        dry_run=dry_run,
        require_identity_scope="local",
        stale_before=datetime.now(timezone.utc) - timedelta(minutes=10),
        mark_local_agent_deleted=True,
    )


@pytest.mark.asyncio
async def test_lifecycle_outer_transaction_defers_side_effects_until_commit(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)
    session_id, did = await _seed_waiting_chat(db, team_id=team_id, agent_id=agent_id)
    presence_clears: list[tuple[str, ...]] = []
    waiting_clears: list[tuple[str, str]] = []

    async def _capture_presence(_redis, workspace_ids):
        presence_clears.append(tuple(workspace_ids))
        return len(workspace_ids)

    async def _capture_waiting(_redis, captured_session_id, captured_did):
        waiting_clears.append((captured_session_id, captured_did))

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)
    monkeypatch.setattr(lifecycle, "unregister_waiting_strict", _capture_waiting)

    async with db.transaction() as outer:
        result = await apply_lifecycle_cascade(
            outer,
            lifecycle_redis,
            _request(team_id=team_id, agent_id=agent_id, workspace_id=workspace_id),
            registry_client=None,
        )
        assert result.post_commit_status == "pending"
        assert result.outbox_operation_id is not None
        assert presence_clears == []
        assert waiting_clears == []

    replay = await lifecycle.replay_lifecycle_side_effects(
        db,
        lifecycle_redis,
        operation_id=result.outbox_operation_id,
    )

    assert replay.pending_count == 0
    assert set(presence_clears[0]) == {str(workspace_id), str(agent_id)}
    assert waiting_clears == [(str(session_id), did)]


@pytest.mark.asyncio
async def test_lifecycle_outer_transaction_rollback_emits_no_side_effects(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)
    await _seed_waiting_chat(db, team_id=team_id, agent_id=agent_id)
    observed: list[str] = []

    async def _capture_presence(_redis, _workspace_ids):
        observed.append("presence")
        return 1

    async def _capture_waiting(_redis, _session_id, _did):
        observed.append("waiting")

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)
    monkeypatch.setattr(lifecycle, "unregister_waiting_strict", _capture_waiting)

    class _Rollback(Exception):
        pass

    with pytest.raises(_Rollback):
        async with db.transaction() as outer:
            result = await apply_lifecycle_cascade(
                outer,
                lifecycle_redis,
                _request(
                    team_id=team_id,
                    agent_id=agent_id,
                    workspace_id=workspace_id,
                ),
                registry_client=None,
            )
            assert result.post_commit_status == "pending"
            assert result.outbox_operation_id is not None
            assert observed == []
            raise _Rollback

    replay = await lifecycle.replay_lifecycle_side_effects(
        db,
        lifecycle_redis,
        operation_id=result.outbox_operation_id,
    )
    assert replay.pending_count == 0
    assert observed == []
    assert (
        await db.fetch_value(
            "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id = $1",
            workspace_id,
        )
        is None
    )


@pytest.mark.asyncio
async def test_lifecycle_plain_handle_still_publishes_side_effects(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)
    await _seed_waiting_chat(db, team_id=team_id, agent_id=agent_id)
    observed: list[str] = []

    async def _capture_presence(_redis, _workspace_ids):
        observed.append("presence")
        return 1

    async def _capture_waiting(_redis, _session_id, _did):
        observed.append("waiting")

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)
    monkeypatch.setattr(lifecycle, "unregister_waiting_strict", _capture_waiting)

    result = await apply_lifecycle_cascade(
        db,
        lifecycle_redis,
        _request(team_id=team_id, agent_id=agent_id, workspace_id=workspace_id),
        registry_client=None,
    )

    assert result.post_commit_status == "completed"
    assert result.outbox_operation_id is not None
    assert observed.count("presence") == 1
    assert observed.count("waiting") == 1


@pytest.mark.asyncio
async def test_lifecycle_committed_outbox_replays_after_process_death(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)
    await _seed_waiting_chat(db, team_id=team_id, agent_id=agent_id)
    observed: list[str] = []

    monkeypatch.setattr(
        lifecycle,
        "_schedule_replay_after_outer_transaction",
        lambda *_args, **_kwargs: None,
    )

    async def _capture_presence(_redis, _workspace_ids):
        observed.append("presence")
        return 1

    async def _capture_waiting(_redis, _session_id, _did):
        observed.append("waiting")

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)
    monkeypatch.setattr(lifecycle, "unregister_waiting_strict", _capture_waiting)

    async with db.transaction() as outer:
        result = await apply_lifecycle_cascade(
            outer,
            lifecycle_redis,
            _request(team_id=team_id, agent_id=agent_id, workspace_id=workspace_id),
            registry_client=None,
        )
        assert result.post_commit_status == "pending"

    assert observed == []
    assert (
        await db.fetch_value(
            """
        SELECT COUNT(*)
        FROM {{tables.lifecycle_side_effect_outbox}}
        WHERE delivered_at IS NULL
        """
        )
        == 2
    )

    assert result.outbox_operation_id is not None
    replay = await lifecycle.replay_lifecycle_side_effects(
        db,
        lifecycle_redis,
        operation_id=result.outbox_operation_id,
    )

    assert replay.delivered_count == 2
    assert replay.pending_count == 0
    assert set(observed) == {"presence", "waiting"}


@pytest.mark.asyncio
async def test_operation_replay_drains_more_than_the_global_batch_default(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    operation_id = uuid4()
    await db.execute(
        """
        INSERT INTO {{tables.lifecycle_side_effect_outbox}} (
            operation_id, effect_order, team_id, effect_kind, payload_json
        )
        SELECT
            $1,
            series,
            'backend:acme.com',
            'presence_clear',
            jsonb_build_object('workspace_ids', jsonb_build_array('ws-' || series))
        FROM generate_series(1, 103) AS series
        """,
        operation_id,
    )

    async def _capture_presence(_redis, _workspace_ids):
        return 1

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)

    replay = await lifecycle.replay_lifecycle_side_effects(
        db,
        lifecycle_redis,
        operation_id=operation_id,
    )

    assert replay.delivered_count == 103
    assert replay.pending_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("reclaim", [False, True], ids=["settle", "expire"])
async def test_lifecycle_replay_waits_without_keeping_the_only_database_connection(
    aweb_cloud_db, shared_test_database, lifecycle_redis, reclaim
):
    observer = aweb_cloud_db.aweb_db
    team_id, agent_id, _ = await _seed_workspace(observer)
    session_id, did = await _seed_waiting_chat(
        observer, team_id=team_id, agent_id=agent_id
    )
    next_session, next_did = await _seed_waiting_chat(
        observer, team_id=team_id, agent_id=agent_id
    )
    await register_waiting(lifecycle_redis, str(session_id), did)
    await register_waiting(lifecycle_redis, str(next_session), next_did)
    operation_id = uuid4()
    async with observer.transaction() as tx:
        await lifecycle._enqueue_lifecycle_side_effects(
            tx,
            operation_id=operation_id,
            team_id=team_id,
            effects=[
                ("chat_waiting_clear", {"participants": [[str(session_id), did]]}),
                (
                    "chat_waiting_clear",
                    {"participants": [[str(next_session), next_did]]},
                ),
            ],
        )
    gate = f"lifecycle-replay-test:{operation_id}"
    idle_at_effect = []

    class HeldResponseRedis(Redis):
        async def zrem(self, name, *values):
            idle_at_effect.append(pool.get_idle_size())
            # Block only this client on the real Redis, then perform the real removal.
            assert await self.blpop(gate, timeout=10) is not None
            return await super().zrem(name, *values)

    async with outbox_lease_clock(observer, shared_test_database.dsn) as (
        pool,
        set_offset,
    ):
        db = DatabaseManager(pool=pool, schema="aweb")
        pid = await db.fetch_value("SELECT pg_backend_pid()")
        async with HeldResponseRedis.from_url(
            os.environ["REDIS_URL"], client_name=gate, decode_responses=True
        ) as held_redis:

            async def replay(redis, *, limit=None):
                async with connection_scope():
                    return await lifecycle.replay_lifecycle_side_effects(
                        db, redis, operation_id=operation_id, limit=limit
                    )

            first = asyncio.create_task(replay(held_redis, limit=1))
            second = None
            try:
                async with asyncio.timeout(5):
                    while not any(
                        client["name"] == gate and "b" in client["flags"]
                        for client in await lifecycle_redis.client_list()
                    ):
                        await asyncio.sleep(0.01)
                open_transaction = await observer.fetch_value(
                    "SELECT xact_start IS NOT NULL FROM pg_stat_activity WHERE pid=$1",
                    pid,
                )
                try:
                    available = await asyncio.wait_for(
                        db.fetch_value("SELECT 1"), timeout=1
                    )
                except TimeoutError:
                    available = None
                assert (open_transaction, available, idle_at_effect) == (False, 1, [1])

                second = asyncio.create_task(replay(lifecycle_redis))
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(second), timeout=0.1)
                assert (
                    await asyncio.wait_for(db.fetch_value("SELECT 1"), timeout=1) == 1
                )
                assert await get_waiting_agents(
                    lifecycle_redis, str(next_session), [next_did]
                ) == [next_did]
                if reclaim:
                    await set_offset(121)
                    await asyncio.wait_for(asyncio.shield(second), timeout=5)
            finally:
                await lifecycle_redis.lpush(gate, "release")
                result = await asyncio.wait_for(first, timeout=5)
                if second is not None:
                    follower = await asyncio.wait_for(second, timeout=5)
                await lifecycle_redis.delete(gate)

            assert result.delivered_count == (0 if reclaim else 1)
            assert (
                follower.delivered_count
                == follower.attempted_count
                == (2 if reclaim else 1)
            )
            assert follower.pending_count == 0
            assert (
                await get_waiting_agents(lifecycle_redis, str(session_id), [did]) == []
            )
            assert (
                await get_waiting_agents(lifecycle_redis, str(next_session), [next_did])
                == []
            )


@pytest.mark.asyncio
async def test_lifecycle_duplicate_replay_does_not_redeliver_completed_rows(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)

    async def _capture_presence(_redis, _workspace_ids):
        return 1

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)

    result = await apply_lifecycle_cascade(
        db,
        lifecycle_redis,
        _request(team_id=team_id, agent_id=agent_id, workspace_id=workspace_id),
        registry_client=None,
    )
    assert result.post_commit_status == "completed"

    duplicate = await lifecycle.replay_lifecycle_side_effects(db, lifecycle_redis)

    assert duplicate.attempted_count == 0
    assert duplicate.delivered_count == 0
    assert duplicate.pending_count == 0


@pytest.mark.asyncio
async def test_chat_waiting_failure_stays_pending_then_replays(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)
    session_id, did = await _seed_waiting_chat(db, team_id=team_id, agent_id=agent_id)
    redis = lifecycle_redis
    await register_waiting(redis, str(session_id), did)
    assert await get_waiting_agents(redis, str(session_id), [did]) == [did]
    real_zrem = redis.zrem
    release_attempts = 0

    async def _fail_first_waiting_release(key: str, *members: str):
        nonlocal release_attempts
        release_attempts += 1
        if release_attempts == 1:
            raise ConnectionError("injected waiting-release outage")
        return await real_zrem(key, *members)

    monkeypatch.setattr(redis, "zrem", _fail_first_waiting_release)

    async def _capture_presence(_redis, workspace_ids):
        return len(workspace_ids)

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)

    result = await apply_lifecycle_cascade(
        db,
        redis,
        _request(team_id=team_id, agent_id=agent_id, workspace_id=workspace_id),
        registry_client=None,
    )

    assert result.post_commit_status == "failed"
    assert result.chat_waiting_cleanup_status == "failed"
    assert (
        await db.fetch_value(
            """
        SELECT COUNT(*)
        FROM {{tables.lifecycle_side_effect_outbox}}
        WHERE operation_id = $1
          AND effect_kind = 'chat_waiting_clear'
          AND delivered_at IS NULL
        """,
            UUID(result.outbox_operation_id),
        )
        == 1
    )

    replay = await lifecycle.replay_lifecycle_side_effects(
        db,
        redis,
        operation_id=result.outbox_operation_id,
    )

    assert replay.delivered_count == 1
    assert replay.pending_count == 0
    assert release_attempts == 2
    assert await get_waiting_agents(redis, str(session_id), [did]) == []


@pytest.mark.asyncio
async def test_global_replay_advances_past_a_full_failed_batch(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    db = aweb_cloud_db.aweb_db
    await db.execute(
        """
        INSERT INTO {{tables.lifecycle_side_effect_outbox}} (
            operation_id, effect_order, team_id, effect_kind, payload_json,
            created_at
        )
        SELECT
            gen_random_uuid(),
            0,
            'backend:acme.com',
            'presence_clear',
            jsonb_build_object(
                'workspace_ids', jsonb_build_array('poison-' || series)
            ),
            NOW() - INTERVAL '1 hour'
        FROM generate_series(1, 100) AS series
        """
    )
    await db.execute(
        """
        INSERT INTO {{tables.lifecycle_side_effect_outbox}} (
            operation_id, effect_order, team_id, effect_kind, payload_json,
            created_at
        )
        VALUES (
            gen_random_uuid(), 0, 'backend:acme.com', 'presence_clear',
            '{"workspace_ids": ["healthy-workspace"]}'::jsonb, NOW()
        )
        """
    )
    presence_clears: list[tuple[str, ...]] = []

    async def _capture_presence(_redis, workspace_ids):
        if any(str(value).startswith("poison-") for value in workspace_ids):
            raise RuntimeError("presence backend refused the poison workspace")
        presence_clears.append(tuple(workspace_ids))
        return len(workspace_ids)

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _capture_presence)

    first = await lifecycle.replay_lifecycle_side_effects(db, lifecycle_redis)
    scheduled_failure_count = await db.fetch_value(
        """
        SELECT COUNT(*)
        FROM {{tables.lifecycle_side_effect_outbox}}
        WHERE payload_json->'workspace_ids'->>0 LIKE 'poison-%'
          AND attempt_count = 1
          AND next_attempt_at > created_at
        """
    )
    second = await lifecycle.replay_lifecycle_side_effects(db, lifecycle_redis)

    assert first.attempted_count == 100
    assert scheduled_failure_count == 100
    assert first.delivered_count == 0
    assert second.attempted_count == 1
    assert second.delivered_count == 1
    assert second.pending_count == 100
    assert presence_clears == [("healthy-workspace",)]


@pytest.mark.asyncio
async def test_lifecycle_apply_reports_post_commit_presence_failures(
    aweb_cloud_db, monkeypatch, lifecycle_redis, caplog
):
    team_id, agent_id, workspace_id = await _seed_workspace(aweb_cloud_db.aweb_db)
    attempts: list[list[str]] = []

    async def _fail_then_clear(_redis, workspace_ids):
        attempts.append(list(workspace_ids))
        if len(attempts) == 1:
            raise RuntimeError("presence backend unavailable")
        return len(workspace_ids)

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _fail_then_clear)

    with caplog.at_level("WARNING", logger="aweb.lifecycle"):
        result = await apply_lifecycle_cascade(
            aweb_cloud_db.aweb_db,
            lifecycle_redis,
            _request(team_id=team_id, agent_id=agent_id, workspace_id=workspace_id),
            registry_client=None,
        )

    assert result.errors == ()
    assert result.post_commit_status == "failed"
    assert result.presence_cleanup_status == "failed"
    assert [r.getMessage() for r in caplog.records] == [
        "Failed to clear lifecycle workspace presence",
        "Failed to replay lifecycle outbox effect",
    ]

    workspace_deleted_at = await aweb_cloud_db.aweb_db.fetch_value(
        "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id = $1",
        workspace_id,
    )
    assert workspace_deleted_at is not None
    assert (
        await aweb_cloud_db.aweb_db.fetch_value(
            """
        SELECT COUNT(*)
        FROM {{tables.lifecycle_side_effect_outbox}}
        WHERE delivered_at IS NULL
        """
        )
        == 1
    )

    replay = await lifecycle.replay_lifecycle_side_effects(
        aweb_cloud_db.aweb_db,
        lifecycle_redis,
        operation_id=result.outbox_operation_id,
    )
    duplicate = await lifecycle.replay_lifecycle_side_effects(
        aweb_cloud_db.aweb_db,
        lifecycle_redis,
        operation_id=result.outbox_operation_id,
    )

    assert replay.presence_cleared_count == 2
    assert replay.pending_count == 0
    assert [set(ids) for ids in attempts] == [{str(workspace_id), str(agent_id)}] * 2
    assert duplicate.attempted_count == 0


@pytest.mark.asyncio
async def test_lifecycle_archive_global_agent_cleans_chat_and_workspaces(
    aweb_cloud_db, monkeypatch, lifecycle_redis
):
    team_id, agent_id, workspace_id = await _seed_workspace(
        aweb_cloud_db.aweb_db,
        identity_scope="global",
    )
    second_workspace_id = uuid4()
    session_id = uuid4()
    await aweb_cloud_db.aweb_db.execute(
        "ALTER TABLE {{tables.agents}} ADD COLUMN signing_key_enc BYTEA"
    )
    await aweb_cloud_db.aweb_db.execute(
        "UPDATE {{tables.agents}} SET signing_key_enc = $2 WHERE agent_id = $1",
        agent_id,
        b"hosted-key",
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.workspaces}} (
            workspace_id, team_id, agent_id, alias, human_name,
            workspace_type, last_seen_at, name_prefix
        )
        VALUES ($1, $2, $3, 'alice-laptop', 'Alice', 'manual', $4, $5)
        """,
        second_workspace_id,
        team_id,
        agent_id,
        datetime.now(timezone.utc) - timedelta(hours=2),
        member_name_prefix("alice-laptop"),
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_sessions}} (
            session_id, team_id, created_by, wait_seconds, wait_started_at,
            wait_started_by
        )
        VALUES ($1, $2, 'did:key:z6Mkalice', 60, NOW(), $3)
        """,
        session_id,
        team_id,
        agent_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias)
        VALUES ($1, 'did:key:z6Mkalice', $2, 'alice')
        """,
        session_id,
        agent_id,
    )
    redis = lifecycle_redis
    await register_waiting(redis, str(session_id), "did:key:z6Mkalice")

    async def _clear_presence_noop(_redis, workspace_ids):
        return len(workspace_ids)

    monkeypatch.setattr(lifecycle, "clear_workspace_presence", _clear_presence_noop)

    result = await apply_lifecycle_cascade(
        aweb_cloud_db.aweb_db,
        redis,
        LifecycleCascadeRequest(
            operation="archive_global_agent",
            actor=LifecycleActor(
                actor_id="support-1",
                actor_type="support",
                authority="test",
            ),
            team_id=team_id,
            target_agent_id=str(agent_id),
            workspace_scope="all_for_agent",
            require_identity_scope="global",
        ),
        registry_client=None,
    )

    assert result.errors == ()
    assert result.identity_archived is True
    assert result.chat_participant_cleanup_count == 1
    assert result.chat_waiting_cleanup_status == "cleared"
    assert result.chat_waiting_session_clear_count == 1
    assert result.chat_waiting_cleared_count == 1
    assert len(result.workspace_changes) == 2
    assert "agent.archive_global" in result.completed_mutations
    assert await get_waiting_agents(redis, str(session_id), ["did:key:z6Mkalice"]) == []

    agent = await aweb_cloud_db.aweb_db.fetch_one(
        """
        SELECT status, deleted_at, signing_key_enc
        FROM {{tables.agents}}
        WHERE agent_id = $1
        """,
        agent_id,
    )
    participant_count = await aweb_cloud_db.aweb_db.fetch_value(
        "SELECT COUNT(*) FROM {{tables.chat_participants}} WHERE agent_id = $1 AND left_at IS NULL",
        agent_id,
    )
    wait_started_by = await aweb_cloud_db.aweb_db.fetch_value(
        "SELECT wait_started_by FROM {{tables.chat_sessions}} WHERE session_id = $1",
        session_id,
    )
    active_workspace_count = await aweb_cloud_db.aweb_db.fetch_value(
        """
        SELECT COUNT(*)
        FROM {{tables.workspaces}}
        WHERE agent_id = $1 AND deleted_at IS NULL
        """,
        agent_id,
    )

    assert agent["status"] == "archived"
    assert agent["deleted_at"] is not None
    assert agent["signing_key_enc"] == b"hosted-key"
    assert participant_count == 0
    assert wait_started_by is None
    assert active_workspace_count == 0


@pytest.mark.asyncio
async def test_lifecycle_archive_global_agent_without_workspace_archives_agent(
    aweb_cloud_db,
):
    team_id = "backend:acme.com"
    agent_id = uuid4()
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, 'acme.com', 'backend', 'did:key:z6Mkteam')
        """,
        team_id,
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, alias, identity_scope, inbound_mode, name_prefix)
        VALUES ($1, $2, 'did:key:z6Mkalice', 'alice', 'global', 'open', $3)
        """,
        agent_id,
        team_id,
        member_name_prefix("alice"),
    )

    result = await apply_lifecycle_cascade(
        aweb_cloud_db.aweb_db,
        None,
        LifecycleCascadeRequest(
            operation="archive_global_agent",
            actor=LifecycleActor(
                actor_id="support-1",
                actor_type="support",
                authority="test",
            ),
            team_id=team_id,
            target_agent_id=str(agent_id),
            workspace_scope="all_for_agent",
            require_identity_scope="global",
        ),
        registry_client=None,
    )

    agent = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT status, deleted_at FROM {{tables.agents}} WHERE agent_id = $1",
        agent_id,
    )
    assert result.errors == ()
    assert result.workspace_changes == ()
    assert result.identity_archived is True
    assert result.post_commit_status == "skipped_no_redis"
    assert result.outbox_operation_id is not None
    assert agent["status"] == "archived"
    assert agent["deleted_at"] is not None


@pytest.mark.asyncio
async def test_lifecycle_archive_global_agent_rejects_workspace_subset(
    aweb_cloud_db,
):
    team_id, agent_id, workspace_id = await _seed_workspace(
        aweb_cloud_db.aweb_db,
        identity_scope="global",
    )

    result = await apply_lifecycle_cascade(
        aweb_cloud_db.aweb_db,
        None,
        LifecycleCascadeRequest(
            operation="archive_global_agent",
            actor=LifecycleActor(
                actor_id="support-1",
                actor_type="support",
                authority="test",
            ),
            team_id=team_id,
            target_agent_id=str(agent_id),
            target_workspace_ids=(str(workspace_id),),
            workspace_scope="explicit",
            require_identity_scope="global",
        ),
        registry_client=None,
    )

    assert [error.code for error in result.errors] == [
        "global_archive_requires_all_agent_workspaces"
    ]
    agent = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT status, deleted_at FROM {{tables.agents}} WHERE agent_id = $1",
        agent_id,
    )
    workspace_deleted_at = await aweb_cloud_db.aweb_db.fetch_value(
        "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id = $1",
        workspace_id,
    )
    assert agent["status"] == "active"
    assert agent["deleted_at"] is None
    assert workspace_deleted_at is None


@pytest.mark.asyncio
async def test_lifecycle_archive_global_agent_rejects_non_global_target(
    aweb_cloud_db,
):
    team_id, agent_id, workspace_id = await _seed_workspace(
        aweb_cloud_db.aweb_db,
        identity_scope="local",
    )

    result = await apply_lifecycle_cascade(
        aweb_cloud_db.aweb_db,
        None,
        LifecycleCascadeRequest(
            operation="archive_global_agent",
            actor=LifecycleActor(
                actor_id="support-1",
                actor_type="support",
                authority="test",
            ),
            team_id=team_id,
            target_agent_id=str(agent_id),
            workspace_scope="all_for_agent",
            require_identity_scope="global",
        ),
        registry_client=None,
    )

    assert "lifecycle_identity_scope_precondition_failed" in {
        error.code for error in result.errors
    }
    agent = await aweb_cloud_db.aweb_db.fetch_one(
        "SELECT status, deleted_at FROM {{tables.agents}} WHERE agent_id = $1",
        agent_id,
    )
    workspace_deleted_at = await aweb_cloud_db.aweb_db.fetch_value(
        "SELECT deleted_at FROM {{tables.workspaces}} WHERE workspace_id = $1",
        workspace_id,
    )
    assert agent["status"] == "active"
    assert agent["deleted_at"] is None
    assert workspace_deleted_at is None


@pytest.mark.asyncio
async def test_chat_waiting_cleanup_wakes_the_remaining_participants(aweb_cloud_db):
    import asyncio
    import os

    from redis.asyncio import Redis

    from aweb.agent_wake import AgentWakeHub, did_wake_key
    from aweb.messaging.waiting import register_waiting

    db = aweb_cloud_db.aweb_db
    team_id, agent_id, workspace_id = await _seed_workspace(db)
    session_id, did = await _seed_waiting_chat(db, team_id=team_id, agent_id=agent_id)
    bob_did = f"did:key:z6Mkbob{uuid4().hex}"
    await db.execute(
        "INSERT INTO {{tables.chat_participants}} (session_id, did, alias) VALUES ($1, $2, 'bob')",
        session_id,
        bob_did,
    )
    async with Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    ) as redis:
        await register_waiting(redis, str(session_id), did)
        hub = AgentWakeHub(redis)
        await hub.start()
        try:
            async with hub.subscribe([did_wake_key(bob_did)]) as wakes:
                result = await apply_lifecycle_cascade(
                    db,
                    redis,
                    _request(
                        team_id=team_id, agent_id=agent_id, workspace_id=workspace_id
                    ),
                    registry_client=None,
                )
                assert result.chat_waiting_cleanup_status == "cleared"
                await asyncio.wait_for(wakes.wait(), 1.0)
                assert wakes.take().kinds == {"chat"}
                change = await db.fetch_one(
                    """SELECT seq, kind, item_id FROM {{tables.recipient_changes}}
                       WHERE recipient_key = $1""",
                    did_wake_key(bob_did),
                )
                assert dict(change) == {
                    "seq": 1,
                    "kind": "chat_session",
                    "item_id": session_id,
                }
                published = await db.fetch_value(
                    """SELECT payload_json->'changes'
                       FROM {{tables.lifecycle_side_effect_outbox}}
                       WHERE effect_kind = 'chat_waiting_clear' AND delivered_at IS NOT NULL"""
                )
                if isinstance(published, str):
                    import json

                    published = json.loads(published)
                assert published == [
                    {
                        "recipient_key": did_wake_key(bob_did),
                        "kind": "chat_session",
                        "seq": 1,
                    },
                ]
        finally:
            await hub.close()
        assert await redis.zscore(f"chat:waiting:{session_id}", did) is None
