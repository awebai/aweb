from __future__ import annotations

import asyncio
from typing import Any, Optional, Protocol

from fastapi import Request
from pgdbm import AsyncDatabaseManager

from .config import get_database_pool_sizes, get_settings
from .connection_scope import DatabaseManager
from .migrations import apply_native_migrations
from awid.db_config import build_database_config


class DatabaseInfrastructure(Protocol):
    """Initialized native managers borrowed from a serving application."""

    @property
    def is_initialized(self) -> bool: ...

    def get_manager(self, name: str = "aweb") -> Any: ...


class DatabaseInfra:
    """
    Shared pgdbm infrastructure for the aweb server.

    Creates a single shared pool and a single database manager
    for the unified aweb schema.
    """

    def __init__(self) -> None:
        self._shared_pool: Optional[Any] = None
        self._manager: Optional[AsyncDatabaseManager] = None
        self._initialized: bool = False
        self._init_lock: asyncio.Lock = asyncio.Lock()
        self._owns_pool: bool = True

    async def initialize(
        self,
        *,
        shared_pool: Optional[Any] = None,
        run_migrations: bool = True,
    ) -> None:
        """Initialize native managers and apply the complete native migration inventory."""
        if self._initialized:
            return

        async with self._init_lock:
            # Double-check after acquiring lock (another coroutine may have initialized)
            if self._initialized:
                return  # type: ignore[unreachable]  # Valid double-checked locking

            ensure_lock_timeout = shared_pool is not None
            if shared_pool is None:
                settings = get_settings()
                ensure_lock_timeout = settings.database_uses_transaction_pooler
                min_connections, max_connections = get_database_pool_sizes(
                    uses_transaction_pooler=settings.database_uses_transaction_pooler
                )
                config = build_database_config(
                    connection_string=settings.database_url,
                    uses_transaction_pooler=settings.database_uses_transaction_pooler,
                    statement_cache_size=settings.database_statement_cache_size,
                    min_connections=min_connections,
                    max_connections=max_connections,
                )
                shared_pool = await AsyncDatabaseManager.create_shared_pool(config)
                self._owns_pool = True
            else:
                # Host application owns lifecycle of the pool.
                self._owns_pool = False

            self._shared_pool = shared_pool

            self._manager = DatabaseManager(
                pool=shared_pool,
                schema="aweb",
                ensure_lock_timeout=ensure_lock_timeout,
            )

            await self._manager.execute('CREATE SCHEMA IF NOT EXISTS "aweb"')
            # Ensure ahead of migration 001, whose unqualified CREATE
            # EXTENSION would otherwise resolve into a pinned pg_catalog on a
            # fresh database and collide with the built-in gen_random_uuid.
            # Idempotent; existing databases already carry the extension.
            await self._manager.execute(
                "CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public"
            )

            if run_migrations:
                await apply_native_migrations(self._manager)

            self._initialized = True

    async def close(self) -> None:
        """Stop this native resource and release only the resources it owns."""
        if self._shared_pool is not None and self._owns_pool:
            await self._shared_pool.close()

        self._manager = None
        self._shared_pool = None
        self._initialized = False
        self._owns_pool = True

    @property
    def is_initialized(self) -> bool:
        """Check if the database infrastructure is initialized."""
        return self._initialized

    def get_manager(self, name: str = "aweb") -> AsyncDatabaseManager:
        """Return the initialized native manager for the requested module."""
        if not self._initialized:
            raise RuntimeError(
                "DatabaseInfra is not initialized. Call 'await db_infra.initialize()' first."
            )
        assert self._manager is not None
        return self._manager


class TransactionInfra:
    """A DatabaseInfra whose aweb manager is an open transaction.

    Service functions take a db and call db.get_manager("aweb"); handing them
    this runs their statements in the caller's transaction, and a nested
    .transaction() becomes a savepoint of it.
    """

    def __init__(self, original: Any, transaction: Any) -> None:
        self.original, self.transaction = original, transaction

    def get_manager(self, name: str = "aweb") -> Any:
        """Return the initialized native manager for the requested module."""
        return self.transaction if name == "aweb" else self.original.get_manager(name)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.original, name)


db_infra = DatabaseInfra()


def get_db_infra(request: Request) -> DatabaseInfra:
    """FastAPI dependency that returns the DatabaseInfra from app state.

    Works in both standalone and library modes since both set app.state.db.
    """
    return request.app.state.db
