from __future__ import annotations

import asyncpg
import pytest

import awid_service.db as db_module
from awid_service.db import AwidDatabaseInfra
from awid_service.testing_templates import fresh_test_database_pool


@pytest.mark.asyncio
async def test_awid_fixture_opens_only_its_shared_pool(shared_test_pool):
    async with shared_test_pool.acquire() as conn:
        clients = await conn.fetchval(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND backend_type = 'client backend'"
        )
        assert clients == shared_test_pool.get_size()
        assert await conn.fetchval("SHOW search_path") == "pg_catalog"


@pytest.mark.asyncio
async def test_fixture_closes_its_pool_and_drops_its_database_after_failure():
    with pytest.raises(RuntimeError, match="test body failed"):
        async with fresh_test_database_pool("pool_cleanup") as (config, pool):
            assert await pool.fetchval("SELECT current_database()") == config.database
            raise RuntimeError("test body failed")

    assert pool.is_closing()
    assert pool.get_size() == 0
    admin = await asyncpg.connect(
        config.model_copy(update={"database": "postgres"}).get_dsn()
    )
    try:
        assert not await admin.fetchval(
            "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)",
            config.database,
        )
    finally:
        await admin.close()


@pytest.mark.asyncio
async def test_service_owned_shared_pool_unpins_search_path(monkeypatch):
    captured_configs = []

    class FakePool:
        async def close(self) -> None:
            pass

    class FakeSettings:
        database_url = "postgresql://registry.example/awid"

    class FakeDatabaseManager:
        def __init__(self, *, pool, schema: str) -> None:
            self.pool = pool
            self.schema = schema

        @classmethod
        async def create_shared_pool(cls, config):
            captured_configs.append(config)
            return FakePool()

        async def execute(self, _query: str) -> None:
            pass

    monkeypatch.setattr(db_module, "get_settings", lambda: FakeSettings())
    monkeypatch.setattr(db_module, "AsyncDatabaseManager", FakeDatabaseManager)

    infra = AwidDatabaseInfra(schema="awid")
    await infra.initialize(run_migrations=False)

    assert len(captured_configs) == 1
    assert captured_configs[0].shared_pool_search_path is None
