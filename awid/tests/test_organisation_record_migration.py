"""The organisation record column arrives by forward migration over shipped 001.

Applied AWID stores hold 001 exactly as shipped; it is never edited. A store
upgraded from that baseline keeps its namespaces, serves them without a
record, and then publishes and serves a signed record like a fresh store.
"""

from __future__ import annotations

import hashlib
import os
from shutil import copyfile
from types import SimpleNamespace

import httpx
import pytest
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager
from redis.asyncio import Redis

from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app
from awid_service.testing_templates import AWID_MIGRATION_DIRECTORY
from conftest import (
    CONTROLLER_ORIGIN,
    controller_keypair,
    send_controller_request,
)
from test_organisation_record_serving import _publish, _read, _record, _signed

# Raw SHA-256 of 001_registry.sql as applied by the shipped registry.
SHIPPED_001_SHA256 = "c5128fe8ecaf4f5c44d1e234bdfc6e5bfb283bbccd7ee3d0d307d8d9062fbce4"
SCHEMA = "awid"


def test_001_is_the_shipped_migration():
    shipped = AWID_MIGRATION_DIRECTORY / "001_registry.sql"
    assert hashlib.sha256(shipped.read_bytes()).hexdigest() == SHIPPED_001_SHA256


@pytest.mark.asyncio
async def test_a_store_upgraded_from_shipped_001_serves_the_signed_record(
    shared_test_pool, tmp_path
):
    shipped = tmp_path / "shipped"
    shipped.mkdir()
    copyfile(
        AWID_MIGRATION_DIRECTORY / "001_registry.sql", shipped / "001_registry.sql"
    )
    db = AsyncDatabaseManager(pool=shared_test_pool, schema=SCHEMA)
    await db.execute(f'CREATE SCHEMA "{SCHEMA}"')
    await AsyncMigrationManager(
        db,
        migrations_path=str(shipped),
        module_name="awid-service",
        migrations_table="schema_migrations",
    ).apply_pending_migrations()
    # unreachable-state: a namespace a shipped registry stored before the record column existed.
    await db.execute(
        "INSERT INTO {{tables.dns_namespaces}} (domain, controller_did, verification_status) "
        "VALUES ('shipped.example', $1, 'verified')",
        controller_keypair()[1],
    )

    infra = AwidDatabaseInfra(schema=SCHEMA)
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=True)
    try:
        async with Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis:
            app = create_app(db_infra=infra, redis=redis)
            app.state.awid_public_origins = (CONTROLLER_ORIGIN,)
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url=CONTROLLER_ORIGIN,
                ) as client:
                    kept = await client.get("/v1/namespaces/shipped.example")
                    assert kept.status_code == 200, kept.text
                    assert "organisation_record" not in kept.json()
                    assert kept.json()["verification_status"] == "verified"

                    env = await _registered(app, client)
                    record = _record(env)
                    response = await _publish(
                        env,
                        organisation_record=await _signed(record, by=env.controller),
                    )
                    assert response["organisation_record"]["record"] == record
                    assert await _read(env) == record
    finally:
        await infra.close()


async def _registered(app, client):
    """The serving tests' namespace, registered on the upgraded store
    through the same route as on a fresh one."""
    env = SimpleNamespace(
        app=app,
        client=client,
        controller=controller_keypair(),
        team=controller_keypair(),
    )
    response = await send_controller_request(
        env,
        "POST",
        "/v1/namespaces",
        {"domain": "local", "operation": "register"},
        {"domain": "local"},
        covering=False,
    )
    assert response.status_code == 200, response.text
    return env
