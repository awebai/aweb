"""Committed federation mutation replay stays available and fair."""

import asyncio
from uuid import UUID, uuid4

import httpx
import pytest
from awid.db_config import build_database_config
from pgdbm import AsyncDatabaseManager

from aweb.connection_scope import DatabaseManager, connection_scope
from aweb.federation.delivery import (
    deliver_federated_phase_b,
    deliver_federation_mutation_outbox,
)
from aweb.outbox_recovery import recover_outboxes
from tests.outbox_lease_clock import outbox_lease_clock
from test_federation_activation_delivery import (
    _DB,
    _envelope,
    _seed_recipient_and_authority,
)


@pytest.mark.asyncio
async def test_federation_replay_releases_its_only_connection_during_the_callback(
    aweb_cloud_db, shared_test_database
):
    observer = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, authority = await _seed_recipient_and_authority(observer, envelope)
    await deliver_federated_phase_b(
        _DB(observer),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=authority,
        registry_client=None,
    )

    request_received = asyncio.Event()
    release_response = asyncio.Event()
    idle_at_callback = None

    async def receive_callback(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            request_received.set()
            await release_response.wait()
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    pool = await AsyncDatabaseManager.create_shared_pool(
        build_database_config(
            connection_string=shared_test_database.dsn,
            min_connections=1,
            max_connections=1,
        )
    )
    try:
        manager = DatabaseManager(pool=pool, schema="aweb")
        pid = await manager.fetch_value("SELECT pg_backend_pid()")
        server = await asyncio.start_server(receive_callback, "127.0.0.1", 0)
        async with server, httpx.AsyncClient(trust_env=False) as http:
            port = server.sockets[0].getsockname()[1]

            async def publisher(event_type, payload):
                nonlocal idle_at_callback
                idle_at_callback = pool.get_idle_size()
                assert event_type == "message.sent"
                assert payload["message_id"] == envelope.message_id
                (await http.post(f"http://127.0.0.1:{port}/publish")).raise_for_status()

            async def replay_in_request():
                async with connection_scope():
                    return await deliver_federation_mutation_outbox(
                        manager, publisher, limit=1
                    )

            replay = asyncio.create_task(replay_in_request())
            try:
                await asyncio.wait_for(request_received.wait(), timeout=5)
                open_transaction = await observer.fetch_value(
                    "SELECT xact_start IS NOT NULL FROM pg_stat_activity WHERE pid=$1",
                    pid,
                )
                try:
                    available = await asyncio.wait_for(
                        manager.fetch_value("SELECT 1"), timeout=1
                    )
                except TimeoutError:
                    available = None
                assert (open_transaction, available, idle_at_callback) == (False, 1, 1)
                assert (
                    await deliver_federation_mutation_outbox(
                        manager, publisher, limit=1
                    )
                    == 0
                )
            finally:
                release_response.set()
                assert await replay == 1
    finally:
        await pool.close()


@pytest.mark.asyncio
async def test_federation_replay_reclaims_expired_work_and_fences_the_old_result(
    aweb_cloud_db,
    shared_test_database,
):
    observer = aweb_cloud_db.aweb_db
    envelope = _envelope()
    recipient, authority = await _seed_recipient_and_authority(observer, envelope)
    await deliver_federated_phase_b(
        _DB(observer),
        envelope=envelope,
        signature="signed-message",
        recipient=recipient,
        authority_token=authority,
        registry_client=None,
    )
    first_started = asyncio.Event()
    second_started = asyncio.Event()
    release_first = asyncio.Event()
    release_second = asyncio.Event()

    async def first_publisher(_, payload):
        assert payload["message_id"] == envelope.message_id
        first_started.set()
        await release_first.wait()

    async def second_publisher(_, payload):
        assert payload["message_id"] == envelope.message_id
        second_started.set()
        await release_second.wait()

    async with outbox_lease_clock(observer, shared_test_database.dsn) as (
        pool,
        set_offset,
    ):
        manager = DatabaseManager(pool=pool, schema="aweb")
        first = asyncio.create_task(
            deliver_federation_mutation_outbox(manager, first_publisher, limit=1)
        )
        second = None
        try:
            await asyncio.wait_for(first_started.wait(), timeout=5)
            await set_offset(121)
            second = asyncio.create_task(
                deliver_federation_mutation_outbox(manager, second_publisher, limit=1)
            )
            await asyncio.wait_for(second_started.wait(), timeout=5)
            release_first.set()
            assert await first == 0
            pending = await manager.fetch_one(
                """
                SELECT attempt_count, delivered_at, claim_expires_at
                FROM {{tables.federation_mutation_outbox}} WHERE message_id = $1
                """,
                UUID(envelope.message_id),
            )
            assert pending["attempt_count"] == 2
            assert (
                pending["delivered_at"] is None
                and pending["claim_expires_at"] is not None
            )
            release_second.set()
            assert await second == 1
        finally:
            release_first.set()
            release_second.set()
            if second is not None:
                await second
            await first


@pytest.mark.asyncio
async def test_recovery_attempts_healthy_101st_row_past_100_failing_callbacks(
    aweb_cloud_db,
):
    manager = aweb_cloud_db.aweb_db
    first = _envelope()
    recipient, authority = await _seed_recipient_and_authority(manager, first)
    envelopes = [
        first.model_copy(
            update={"message_id": str(uuid4()), "conversation_id": str(uuid4())}
        )
        for _ in range(101)
    ]
    for envelope in envelopes:
        await deliver_federated_phase_b(
            _DB(manager),
            envelope=envelope,
            signature="signed-message",
            recipient=recipient,
            authority_token=authority,
            registry_client=None,
        )
    poison = {item.message_id for item in envelopes[:100]}
    healthy = envelopes[-1].message_id
    calls = []
    accepted = []

    async def publisher(event_type, payload):
        assert event_type == "message.sent"
        message_id = payload["message_id"]
        calls.append(message_id)
        if message_id in poison:
            raise RuntimeError("test publisher unavailable for this committed mutation")
        accepted.append(message_id)

    # This is the serving host's callback fault; no recovery/writer code is replaced.
    await recover_outboxes(aweb_db=manager, redis=None, on_mutation=publisher)
    assert len(calls) == 100 and set(calls) == poison
    assert accepted == []
    await recover_outboxes(aweb_db=manager, redis=None, on_mutation=publisher)
    assert accepted == [healthy]
    healthy_row = await manager.fetch_one(
        "SELECT delivered_at,attempt_count,last_error FROM {{tables.federation_mutation_outbox}} WHERE message_id=$1",
        UUID(healthy),
    )
    assert healthy_row["delivered_at"] is not None
    assert healthy_row["attempt_count"] == 1 and healthy_row["last_error"] is None
    assert (
        await manager.fetch_value(
            "SELECT count(*) FROM {{tables.federation_mutation_outbox}} WHERE delivered_at IS NULL"
        )
        == 100
    )

    poison.clear()
    await recover_outboxes(aweb_db=manager, redis=None, on_mutation=publisher)
    assert len(accepted) == 101 and len(set(accepted)) == 101
    assert accepted.count(healthy) == 1
    assert (
        await manager.fetch_value(
            "SELECT count(*) FROM {{tables.federation_mutation_outbox}} WHERE delivered_at IS NULL"
        )
        == 0
    )
    assert await manager.fetch_value("SELECT count(*) FROM {{tables.messages}}") == 101
