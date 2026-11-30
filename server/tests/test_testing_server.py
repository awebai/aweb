"""aweb.testing: this server in library mode, in-process, for the tests of the
services that rely on it. It reaches AWID only through the transport it is
given; AWID_REGISTRY_URL names an address nothing listens on."""

from __future__ import annotations

import json
import logging
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from awid_service.testing import SERVICE_TOKEN, running_registry
from redis.asyncio import Redis

from aweb.testing import running_server
from messaging_actor_support import (
    answer_namespace_authority_from,
    carried_chain_header,
)
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _signed_team_headers,
)

# The AWID client caches team keys in Redis, which other runs share.
TEAM_NAME = f"testing-{uuid4().hex[:12]}"
TEAM_ID = f"{TEAM_NAME}:testing.example"


@pytest_asyncio.fixture
async def stack(test_db_factory, monkeypatch):
    monkeypatch.setenv("AWEB_DATABASE_URL", "postgresql://unused/test")
    monkeypatch.setenv("AWID_SERVICE_TOKEN", SERVICE_TOKEN)
    monkeypatch.setenv("AWID_REGISTRY_URL", "http://127.0.0.1:9")
    awid_db = await test_db_factory.create_db(suffix="testing_awid")
    server_db = await test_db_factory.create_db(suffix="testing_aweb")
    async with Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    ) as redis:
        async with running_registry(awid_db.config.get_dsn(), redis=redis) as registry:
            async with running_server(
                server_db.config.get_dsn(), redis, awid_transport=registry.transport
            ) as server:
                yield SimpleNamespace(registry=registry, server=server)


@pytest.mark.asyncio
async def test_the_server_is_healthy_and_reached_through_its_transport(stack) -> None:
    async with stack.server.client() as client:
        health = await client.get("/health")
    assert health.status_code == 200, health.text
    assert health.json()["status"] == "ok"
    assert [request.url.path for request in stack.server.transport.calls] == ["/health"]
    assert stack.registry.transport.calls[0].url.path == "/health"


async def _own_connections(db) -> dict[str, int]:
    rows = await db.fetch_all(
        "SELECT application_name, count(*) AS n FROM pg_stat_activity"
        " WHERE datname = current_database() GROUP BY application_name"
    )
    return {row["application_name"]: row["n"] for row in rows}


@pytest.mark.asyncio
async def test_each_helper_holds_a_small_pool_under_its_own_name(stack) -> None:
    """Many suites share one Postgres: each helper's pool stays small and says
    whose it is in pg_stat_activity."""
    server_db = stack.server.db.get_manager("aweb")
    registry_db = stack.registry.db
    for db in (server_db, registry_db):
        stats = await db.get_pool_stats()
        assert (stats["min_size"], stats["max_size"]) == (1, 5), stats
    server = await _own_connections(server_db)
    registry = await _own_connections(registry_db)
    assert server.get("aweb_testing_running_server", 0) >= 1, server
    assert registry.get("awid_testing_running_registry", 0) >= 1, registry


class _FailingRedis:
    async def ping(self):
        raise RuntimeError("redis refused")


class _FailingDb:
    def get_manager(self, name: str = "aweb"):
        return self

    async def fetch_value(self, _query: str):
        raise RuntimeError("postgres refused")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "redis_fails,database_fails",
    [(False, False), (False, True), (True, False), (True, True)],
    ids=["healthy", "database-fails", "redis-fails", "both-fail"],
)
async def test_health_and_ready_answer_503_when_a_dependency_fails_and_live_answers_200(
    stack, caplog, redis_fails, database_fails
) -> None:
    caplog.set_level(logging.ERROR, logger="aweb.api")
    state = stack.server.app.state
    redis, db = state.redis, state.db
    if redis_fails:
        state.redis = _FailingRedis()
    if database_fails:
        state.db = _FailingDb()
    try:
        async with stack.server.client() as client:
            health = await client.get("/health")
            ready = await client.get("/ready")
            live = await client.get("/live")
    finally:
        state.redis, state.db = redis, db

    healthy = not (redis_fails or database_fails)
    body = {
        "status": "ok" if healthy else "unhealthy",
        "checks": {
            "native_resources": "ok",
            "redis": "error" if redis_fails else "ok",
            "database": "error" if database_fails else "ok",
        },
    }
    assert (health.status_code, health.json()) == (200 if healthy else 503, body)
    assert (ready.status_code, ready.json()) == (health.status_code, body)
    assert (live.status_code, live.json()) == (200, {"status": "ok"})
    assert ("Health check failed for Redis" in caplog.text) == redis_fails
    assert ("Health check failed for database" in caplog.text) == database_fails


@pytest.mark.asyncio
async def test_a_member_connects_through_the_servers_own_route(stack) -> None:
    team_sk, _, team_did = _make_keypair()
    member_sk, _, member_did = _make_keypair()
    await stack.registry.add_team(TEAM_ID, team_did)
    cert = _make_certificate(
        team_sk, team_did, member_did, team_id=TEAM_ID, alias="alice"
    )
    body = json.dumps({"hostname": "test-host"}).encode()
    headers = _signed_team_headers(
        member_sk, member_did, TEAM_ID, _encode_certificate(cert), body
    )
    # The server admits the member on its creator-signed position: a
    # root-issued agent leaf for its key, in a namespace the server's registry
    # client resolves at the fixture registry.
    registry = stack.registry
    answer_namespace_authority_from(
        stack.server.app.state.awid_registry_client,
        (registry, registry.registry_url),
    )
    headers["X-AWID-ID-Chain"] = await carried_chain_header(
        SimpleNamespace(registry=registry), member_did
    )
    async with stack.server.client() as client:
        connected = await client.post(
            "/v1/connect",
            content=body,
            headers={**headers, "Content-Type": "application/json"},
        )
    assert connected.status_code == 200, connected.text
    assert (connected.json()["team_id"], connected.json()["alias"]) == (
        TEAM_ID,
        "alice",
    )
    assert f"/v1/namespaces/testing.example/teams/{TEAM_NAME}" in {
        request.url.path for request in stack.registry.transport.calls
    }
