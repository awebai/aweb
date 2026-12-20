"""Rehearse the exact Cloud migration command on a fresh synthetic baseline."""

import argparse
import ast
import asyncio
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import asyncpg
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager, DatabaseConfig

LANE_PORTS = {"B256": 55431, "B1G": 55432}
REVISION = "7e0547f88365762f85c5e85a695f2820119006a1"
INDEXES = (
    "idx_conversation_participants_mail_activity",
    "idx_messages_legacy_sender_page",
    "idx_messages_legacy_recipient_page",
    "idx_messages_legacy_peer_unread",
    "idx_messages_conversation_message_order",
    "idx_messages_inbox_message_order",
)
SCHEMAS = {
    "aweb-aweb": "aweb",
    "aweb_naapp_hooks": "aweb",
    "aweb-cloud": "aweb_cloud",
}
BASELINE_CHAINS = (
    ("aweb-aweb", "deployed-server-sql"),
    ("aweb_naapp_hooks", "deployed-nonce-sql"),
    ("aweb-cloud", "deployed-cloud-sql"),
)


def fixture_counts(path, key):
    for statement in ast.parse(path.read_text(), filename=str(path)).body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == key for target in statement.targets
        ):
            return ast.literal_eval(statement.value)
    raise ValueError(f"missing fixture count map {key}")


def baseline_receipts(fixture):
    rows = (fixture / "BASELINE-LEDGER.tsv").read_text().splitlines()[1:]
    observed = [tuple(line.split("\t")) for line in rows]
    return {row for row in observed if row[0] in SCHEMAS}


async def read_receipts(db):
    rows = []
    for schema in sorted(set(SCHEMAS.values())):
        rows.extend(
            await db.fetch(
                f"SELECT module_name, filename, checksum, execution_time_ms "
                f"FROM {schema}.schema_migrations ORDER BY module_name, filename"
            )
        )
    return rows


def verify_receipts(rows, expected):
    actual = sorted((row["module_name"], row["filename"], row["checksum"]) for row in rows)
    wanted = sorted(expected)
    emit(
        "ledger-comparison",
        fields=["module", "filename", "checksum"],
        expected=wanted,
        actual=actual,
        actual_duplicates=len(actual) - len(set(actual)),
    )
    if actual != wanted:
        raise RuntimeError("database receipts differ from the verified ledger")


def emit(phase, **evidence):
    print(json.dumps({"phase": phase, **evidence}, sort_keys=True), flush=True)


async def restore_schema(dsn, fixture):
    for module, folder in BASELINE_CHAINS:
        config = DatabaseConfig(
            connection_string=dsn, schema=SCHEMAS[module], min_connections=1, max_connections=1
        )
        manager = AsyncDatabaseManager(config)
        await manager.connect()
        try:
            migrations = AsyncMigrationManager(
                manager, migrations_path=str(fixture / folder), module_name=module
            )
            await migrations.apply_pending_migrations()
        finally:
            await manager.disconnect()


def verify_fixture_access(fixture, baseline):
    found = {}
    for module, folder in BASELINE_CHAINS:
        directory = fixture / folder
        names = {item.name for item in directory.iterdir() if item.suffix == ".sql"}
        expected = {name for chain, name, _ in baseline if chain == module}
        if names != expected:
            raise RuntimeError(f"fixture SQL files differ from the ledger for {module}")
        for name in sorted(names):
            with (directory / name).open("rb") as sql:
                if not sql.read(1):
                    raise RuntimeError(f"fixture SQL file is empty: {folder}/{name}")
        found[module] = len(names)
    emit("seed-access", uid=os.geteuid(), chain_files=found)


def table_count_query(schema, table):
    if not table.isidentifier() or not table.isascii():
        raise ValueError(f"invalid fixture table {table!r}")
    return f'SELECT count(*) FROM {schema}."{table}"'


async def seed(dsn, fixture, expected_receipts):
    db = await asyncpg.connect(dsn, timeout=10, command_timeout=60)
    try:
        await db.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public")
        await db.execute("CREATE SCHEMA aweb")
        await db.execute("CREATE SCHEMA aweb_cloud")
    finally:
        await db.close()

    await restore_schema(dsn, fixture)
    native = fixture_counts(fixture / "test_seed.py", "EXPECTED_ROWS")
    cloud = fixture_counts(fixture / "test_hosted_baseline.py", "EXPECTED_CLOUD_ROWS")
    counts = {"aweb": {**native, "owner_act_nonces": 0}, "aweb_cloud": cloud}
    if sum(len(tables) for tables in counts.values()) != 41:
        raise RuntimeError("fixture count contract changed")
    db = await asyncpg.connect(dsn, timeout=10, command_timeout=60)
    try:
        verify_receipts(await read_receipts(db), expected_receipts)
        async with db.transaction():
            for schema, tables in counts.items():
                for table, expected in tables.items():
                    start = expected if table == "schema_migrations" else 0
                    if await db.fetchval(table_count_query(schema, table)) != start:
                        raise RuntimeError(f"fixture table is not ready to seed: {schema}.{table}")
            await db.execute((fixture / "seed.sql").read_text().replace("$1", "2600"))
            await db.execute((fixture / "seed-cloud.sql").read_text())
            for schema, tables in counts.items():
                for table, expected in tables.items():
                    if await db.fetchval(table_count_query(schema, table)) != expected:
                        raise RuntimeError(f"fixture count differed: {schema}.{table}")
        size = await db.fetchrow(
            """SELECT pg_database_size(current_database()) AS database_bytes,
                      pg_total_relation_size('aweb.messages') AS messages_bytes"""
        )
        emit("baseline", receipts=len(expected_receipts), checked_tables=41, **dict(size))
    finally:
        await db.close()


def check_pending(expected):
    report = subprocess.run(
        ["aweb-cloud", "migrations", "pending", "--json"],
        stdout=subprocess.PIPE,
        text=True,
        timeout=60,
        check=True,
    )
    data = json.loads(report.stdout)
    emit("pending", report=data)
    if (
        data["git_sha"] != REVISION
        or data["read_only"] is not True
        or data["pgcrypto"] is not True
        or data["pending"] != len(expected)
        or set(data["modules"]) != set(SCHEMAS)
    ):
        raise RuntimeError("release migration report has the wrong provenance or scope")
    for module, state in data["modules"].items():
        pending = expected if module == "aweb-aweb" else []
        if state != {"pending": pending, "modified": [], "unknown": []}:
            raise RuntimeError(f"pending inventory differed for {module}")


async def verify_final(dsn, expected):
    from aweb.migrations import pending_native_migrations

    db = await asyncpg.connect(dsn, timeout=10, command_timeout=60)
    try:
        receipts = await read_receipts(db)
        verify_receipts(receipts, expected)
        emit("release-ledger", receipts=[dict(row) for row in receipts])
        indexes = await db.fetch(
            """SELECT c.relname AS name, i.indisvalid, i.indisready, pg_get_indexdef(c.oid) AS definition
               FROM pg_index i JOIN pg_class c ON i.indexrelid = c.oid
               JOIN pg_namespace n ON c.relnamespace = n.oid
               WHERE n.nspname = 'aweb' AND c.relname = ANY($1::text[]) ORDER BY c.relname""",
            INDEXES,
        )
        emit("indexes", indexes=[dict(row) for row in indexes])
        if len(indexes) != len(INDEXES) or not all(r["indisvalid"] and r["indisready"] for r in indexes):
            raise RuntimeError("expected indexes must be present, ready and valid")
    finally:
        await db.close()

    config = DatabaseConfig(connection_string=dsn, schema="aweb", min_connections=1, max_connections=1)
    manager = AsyncDatabaseManager(config)
    await manager.connect()
    try:
        status = await pending_native_migrations(manager)
        emit(
            "native-readiness",
            ready=status.ready,
            pending_notices=status.pending_thread_state_notices,
            pending_mail_summary=status.pending_mail_summary,
            pending_chat_state=status.pending_chat_state,
        )
        if not status.ready:
            raise RuntimeError("native data phases did not finish")
    finally:
        await manager.disconnect()


async def main(args):
    dsn = os.environ["AWEB_CLOUD_DATABASE_URL"]
    endpoint = urlsplit(dsn)
    if (
        endpoint.scheme != "postgresql"
        or endpoint.hostname != "127.0.0.1"
        or endpoint.port != LANE_PORTS[args.lane]
        or endpoint.path != f"/adyx44_{args.lane.lower()}"
        or endpoint.query
        or endpoint.fragment
    ):
        raise RuntimeError("database must be the isolated rehearsal lane")
    baseline = baseline_receipts(args.fixture)
    ledger = json.loads(args.ledger.read_text())
    pending = ledger["pending_native_files"]
    release = {
        (row["module"], Path(row["path"]).name, row["pgdbm_sha256"])
        for row in ledger["migrations"]
        if row["module"] == "aweb-aweb" and Path(row["path"]).name in pending
    }
    if len(baseline) != 25 or len(release) != 14 or {row[1] for row in release} != set(pending):
        raise RuntimeError("expected 25 baseline receipts and 14 distinct release migrations")
    if args.phase == "seed":
        verify_fixture_access(args.fixture, baseline)
        await seed(dsn, args.fixture, baseline)
        check_pending(pending)
    else:
        check_pending([])
        await verify_final(dsn, baseline | release)
        emit("lane-sql-complete", lane=args.lane)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("seed", "verify"))
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--lane", choices=LANE_PORTS, required=True)
    asyncio.run(main(parser.parse_args()))
