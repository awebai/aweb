"""The aweb server's ordinary database pool size, apart from transaction-pooler mode."""

from __future__ import annotations

import re

import pytest
from pgdbm import DatabaseConfig

from aweb.config import get_settings
from aweb.db import DatabaseInfra

POOL_ENV = (
    "AWEB_DATABASE_MIN_CONNECTIONS",
    "AWEB_DATABASE_MAX_CONNECTIONS",
    "AWEB_DATABASE_USES_TRANSACTION_POOLER",
    "DATABASE_USES_TRANSACTION_POOLER",
    "AWEB_DATABASE_STATEMENT_CACHE_SIZE",
    "DATABASE_STATEMENT_CACHE_SIZE",
)


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("AWEB_DATABASE_URL", "postgresql://aweb@localhost/aweb")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("AWEB_DATABASE_URL_FILE", raising=False)
    for name in POOL_ENV:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.mark.parametrize(
    "minimum,maximum,message",
    [
        ("-1", None, "AWEB_DATABASE_MIN_CONNECTIONS must be at least 0"),
        (None, "0", "AWEB_DATABASE_MAX_CONNECTIONS must be at least 1"),
        (
            "6",
            "5",
            "AWEB_DATABASE_MIN_CONNECTIONS (6) exceeds AWEB_DATABASE_MAX_CONNECTIONS (5)",
        ),
        ("x", None, "AWEB_DATABASE_MIN_CONNECTIONS must be an integer"),
        (
            None,
            "5",
            "AWEB_DATABASE_MAX_CONNECTIONS (5) is below the default minimum of 10",
        ),
        (
            "21",
            None,
            "AWEB_DATABASE_MIN_CONNECTIONS (21) exceeds the default maximum of 20",
        ),
    ],
)
@pytest.mark.asyncio
async def test_invalid_sizes_refuse_the_standalone_start_only(
    env, shared_test_pool, minimum, maximum, message
):
    if minimum is not None:
        env.setenv("AWEB_DATABASE_MIN_CONNECTIONS", minimum)
    if maximum is not None:
        env.setenv("AWEB_DATABASE_MAX_CONNECTIONS", maximum)
    # The settings an embedded server also reads do not carry the pool sizes.
    get_settings()
    standalone = DatabaseInfra()
    with pytest.raises(ValueError, match=re.escape(message)):
        await standalone.initialize(run_migrations=False)
    assert not standalone.is_initialized
    # A server that borrows its host's pool never reads them.
    borrowed = DatabaseInfra()
    await borrowed.initialize(shared_pool=shared_test_pool, run_migrations=False)
    try:
        assert borrowed.is_initialized
    finally:
        await borrowed.close()


async def _pool_sizes(env, test_db_factory, suffix: str) -> tuple[int, int]:
    """The bounds of the pool the server's own database start opens."""
    db = await test_db_factory.create_db(suffix=suffix)
    env.setenv("AWEB_DATABASE_URL", db.config.get_dsn())
    infra = DatabaseInfra()
    await infra.initialize(run_migrations=False)
    try:
        stats = await infra.get_manager().get_pool_stats()
        return stats["min_size"], stats["max_size"]
    finally:
        await infra.close()


@pytest.mark.asyncio
async def test_the_server_pool_opens_with_the_configured_sizes(env, test_db_factory):
    env.setenv("AWEB_DATABASE_MIN_CONNECTIONS", "1")
    env.setenv("AWEB_DATABASE_MAX_CONNECTIONS", "5")
    assert await _pool_sizes(env, test_db_factory, "aweb_pool_sized") == (1, 5)


@pytest.mark.asyncio
async def test_the_server_pool_keeps_pgdbm_defaults_when_unset(env, test_db_factory):
    defaults = DatabaseConfig(connection_string="postgresql://unused/x")
    assert await _pool_sizes(env, test_db_factory, "aweb_pool_default") == (
        defaults.min_connections,
        defaults.max_connections,
    )


@pytest.mark.asyncio
async def test_pooler_mode_still_bounds_a_larger_size(env, test_db_factory):
    env.setenv("AWEB_DATABASE_USES_TRANSACTION_POOLER", "true")
    env.setenv("AWEB_DATABASE_MIN_CONNECTIONS", "3")
    env.setenv("AWEB_DATABASE_MAX_CONNECTIONS", "9")
    assert await _pool_sizes(env, test_db_factory, "aweb_pool_pooler") == (3, 5)
