"""Minimal pgdbm-backed fixtures for standalone aweb server tests."""

from __future__ import annotations

import os
import runpy
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from asyncpg import Pool

# xdist sets its worker identity before conftest imports. Bind services before
# pgdbm/plugin imports and test modules can capture a parent endpoint.
# This file is both tests.conftest and the CLI auth stack's top-level conftest.
# Resolve our sibling by file, independent of the caller's package search path.
runpy.run_path(str(Path(__file__).with_name("worker_services.py")))[
    "configure_worker_environment"
](os.environ)

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from pgdbm import AsyncDatabaseManager, DatabaseConfig  # noqa: E402

from aweb.connection_scope import DatabaseManager  # noqa: E402
from aweb.migrations import apply_native_migrations  # noqa: E402
from awid.did import did_from_public_key, generate_keypair  # noqa: E402
from awid_service.testing_dns import Zone, served  # noqa: E402
from awid_service.testing_templates import fresh_test_database_pool  # noqa: E402
from tests.connection_held_guard import ConnectionHeldGuard, install  # noqa: E402

# aweb-aegq.2.9: no product code waits on the network while it holds a
# database connection. Every test runs under the guard and fails at teardown
# when product code did (tests/connection_held_guard.py).
_CONNECTION_HELD_GUARD = install(ConnectionHeldGuard())

pytest_plugins = (
    "pgdbm.fixtures.conftest",
    "tests.real_stack",
)


@pytest.fixture(scope="session", autouse=True)
def no_domain_has_a_record():
    """Look-ups are real, and a domain that a test does not name has no record:
    its registry is the client's own. No test asks the internet."""
    with served(Zone(did_from_public_key(generate_keypair()[1]))):
        yield


@pytest.fixture
def zone():
    """The domains' records of one test (awid_service.testing_dns)."""
    with served(Zone(did_from_public_key(generate_keypair()[1]))) as records:
        yield records


@pytest.fixture(scope="session")
def server_js_runtime():
    from tests.js_runtime_tree import (
        prepare_runtime_tree,
        remove_runtime_tree,
        runtime_repo,
    )

    source = Path(__file__).resolve().parents[2]
    root = runtime_repo(source)
    if root == source:
        yield root
        return
    prepare_runtime_tree(source, root)
    try:
        yield root
    finally:
        remove_runtime_tree(root)


os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("AWEB_INTERNAL_AUTH_SECRET", "test-internal-auth-secret")
os.environ.setdefault("AWID_SERVICE_TOKEN", "aweb-server-tests-service-token-32-bytes")


@dataclass(frozen=True)
class SharedTestDatabase:
    """The selected disposable database configuration and its one owned pool."""

    config: DatabaseConfig = field(repr=False)
    pool: Pool = field(repr=False)

    @property
    def dsn(self) -> str:
        return self.config.get_dsn()


@pytest_asyncio.fixture
async def shared_test_database():
    async with fresh_test_database_pool("aweb_server") as (config, pool):
        # Pre-provision pgcrypto in public. On a fresh template0 database,
        # migration 001's unqualified CREATE EXTENSION would otherwise use
        # the pinned pg_catalog and collide with the built-in gen_random_uuid.
        await pool.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public")
        yield SharedTestDatabase(config=config, pool=pool)


@pytest_asyncio.fixture
async def shared_test_pool(shared_test_database):
    """Borrow the same pool; the selected database fixture owns its cleanup."""
    yield shared_test_database.pool


@pytest_asyncio.fixture(scope="session")
async def privacy_database_template():
    from aweb.db import DatabaseInfra
    from aweb.migrations import native_migration_modules
    from awid_service.db import AwidDatabaseInfra
    from awid_service.testing_templates import (
        AWID_MIGRATION_DIRECTORY,
        migrated_test_database,
    )

    modules = [
        (module.module_name, module.migrations_path)
        for module in native_migration_modules()
    ]
    modules.append(("awid-service", AWID_MIGRATION_DIRECTORY))

    async def migrate(pool):
        server = DatabaseInfra()
        registry = AwidDatabaseInfra(schema="privacy_registry")
        try:
            await server.initialize(shared_pool=pool)
            await registry.initialize(shared_pool=pool)
        finally:
            await registry.close()
            await server.close()

    async with migrated_test_database("privacy", modules, migrate) as template:
        yield template


@dataclass(frozen=True)
class DatabaseManagers:
    aweb_db: AsyncDatabaseManager

    @property
    def oss_db(self) -> AsyncDatabaseManager:
        return self.aweb_db


@pytest_asyncio.fixture
async def aweb_cloud_db(shared_test_pool):
    """Database manager for the unified aweb schema tests."""

    temp_manager = AsyncDatabaseManager(pool=shared_test_pool, schema=None)
    await temp_manager.execute("CREATE SCHEMA IF NOT EXISTS aweb")

    # The product's manager, so the connection-held guard sees what it holds.
    aweb_db = DatabaseManager(pool=shared_test_pool, schema="aweb")

    await apply_native_migrations(aweb_db)

    yield DatabaseManagers(aweb_db)


@pytest.fixture(autouse=True)
def _registry_public_origins(monkeypatch):
    """The origin an in-process registry is reached at, set as a deployment
    sets it; a test that serves one elsewhere sets its own."""
    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", "http://registry.test")


@pytest.fixture(autouse=True)
def _no_connection_held_across_the_network():
    """Fail a test whose product code waited on the network holding a connection."""
    _CONNECTION_HELD_GUARD.start()
    yield
    found = _CONNECTION_HELD_GUARD.stop()
    if found:
        pytest.fail(
            "product code held a database connection across a network call "
            "(aweb-aegq.2.9)\n" + "\n".join(f"  {violation}" for violation in found),
            pytrace=False,
        )


def _source_cli_build(tmp_path_factory, name, package, override):
    """One current-source build of a CLI in cli/go, unless override names one."""
    configured = os.environ.get(override)
    if configured:
        # Preserve the explicit artifact override used by release harnesses.
        return Path(configured)
    if os.environ.get("PYTEST_XDIST_WORKER"):
        # Every worker compiling aw at once starved the gate (vm-7b34f721).
        raise RuntimeError(
            f"parallel server workers use one prebuilt {name}: set {override} "
            "(make test-server builds it once)"
        )
    binary = tmp_path_factory.mktemp(f"{name}-cli") / (
        f"{name}.exe" if os.name == "nt" else name
    )
    repo = Path(__file__).resolve().parents[2]
    started = time.monotonic()
    build = subprocess.run(
        ["go", "build", "-o", str(binary), package],
        cwd=repo / "cli/go",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    print(f"shared server-test {name} build: {time.monotonic() - started:.3f}s")
    return binary


@pytest.fixture(scope="session")
def aw_cli_binary(tmp_path_factory):
    """One current-source CLI build for the real-service tests in this run."""
    return _source_cli_build(tmp_path_factory, "aw", "./cmd/aw", "AW_TEST_CLI_BINARY")


@pytest.fixture(scope="session")
def aweb_cli_binary(tmp_path_factory):
    """One current-source build of the standing client, aweb, for this run."""
    return _source_cli_build(
        tmp_path_factory, "aweb", "./aweb/cmd/aweb", "AWEB_TEST_CLI_BINARY"
    )


@pytest.fixture
def source_cli_binary(aw_cli_binary, monkeypatch):
    monkeypatch.setenv("AW_TEST_CLI_BINARY", str(aw_cli_binary))
    return aw_cli_binary


@pytest.fixture
def source_aweb_binary(aweb_cli_binary, monkeypatch):
    monkeypatch.setenv("AWEB_TEST_CLI_BINARY", str(aweb_cli_binary))
    return aweb_cli_binary
