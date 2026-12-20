"""Advance the PostgreSQL clock seen by outbox claims in a disposable test database."""

from contextlib import asynccontextmanager

from awid.db_config import build_database_config
from pgdbm import AsyncDatabaseManager


@asynccontextmanager
async def outbox_lease_clock(observer, dsn, *, max_connections=1):
    await observer.execute(
        """
        CREATE SCHEMA outbox_test_clock;
        CREATE SEQUENCE outbox_test_clock.offset_seconds MINVALUE 0 START WITH 0;
        CREATE FUNCTION outbox_test_clock.clock_timestamp() RETURNS timestamptz
        LANGUAGE SQL VOLATILE AS $$
            SELECT pg_catalog.clock_timestamp() + last_value * INTERVAL '1 second'
            FROM outbox_test_clock.offset_seconds
        $$;
        CREATE FUNCTION outbox_test_clock.statement_timestamp() RETURNS timestamptz
        LANGUAGE SQL STABLE AS $$
            SELECT pg_catalog.statement_timestamp() + last_value * INTERVAL '1 second'
            FROM outbox_test_clock.offset_seconds
        $$;
        """
    )
    pool = await AsyncDatabaseManager.create_shared_pool(
        build_database_config(
            connection_string=dsn,
            min_connections=1,
            max_connections=max_connections,
            shared_pool_search_path="outbox_test_clock, pg_catalog",
        )
    )

    async def set_offset(seconds):
        await observer.fetch_value(
            "SELECT setval('outbox_test_clock.offset_seconds', $1)", seconds
        )

    try:
        yield pool, set_offset
    finally:
        await pool.close()
