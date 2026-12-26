"""Migration 013: where the registry's feed goes on for a server that names its place.

docs/awid-sot.md, "Registry revocation feed": from the place, when the feed has
it with that mark; else from the ends of the last hour.
"""

import base64
import json
import shutil
from uuid import uuid4

import pytest
from awid.did import public_key_from_did
from awid_service.testing import running_registry
from awid_service.testing_templates import AWID_MIGRATION_DIRECTORY
from nacl.signing import VerifyKey
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager, DatabaseConfig
from test_standing_feed_ranges import _encoded, feed_signing_config  # noqa: F401
from test_standing_feed_transactions import _revoke, _standing_handle
from test_team_server_rotation import register_certificate

PATH = "/v1/revocation-feed"


async def _ends(env, count):
    handles = []
    for _ in range(count):
        certificate_id = (await register_certificate(env))["certificate_id"]
        handles.append(_encoded(await _standing_handle(env.db, certificate_id)))
        assert (await _revoke(env, certificate_id)).status_code == 200
    return handles


async def _read(env, **params):
    """The answer in the form with marks, its signature checked."""
    response = await env.client.get(PATH, params=params)
    assert response.status_code == 200, response.text
    claims = response.json()
    key = (await env.client.get("/v1/registry/signing-key")).json()["did_key"]
    signature = base64.urlsafe_b64decode(claims.pop("signature") + "==")
    body = json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    VerifyKey(public_key_from_did(key)).verify(
        b"aweb.revocation-feed/2\n" + body.encode(), signature
    )
    assert set(claims) == {
        "issuer",
        "asked",
        "after",
        "cut",
        "mark",
        "handles",
        "observed_at",
    }
    return claims


@pytest.mark.asyncio
async def test_a_server_goes_on_from_a_place_that_the_feed_has(
    feed_signing_config,  # noqa: F811
    controller_app,
):
    env = controller_app
    empty = await _read(env, mark="")
    assert (empty["asked"], empty["after"], empty["cut"]) == (None, "0", "0")
    assert empty["mark"] is None and empty["handles"] == []

    handles = await _ends(env, 3)
    # unreachable-state: the first end was two hours ago.
    await env.db.execute(
        "UPDATE {{tables.standing_feed_entries}}"
        " SET appended_at = appended_at - interval '2 hours' WHERE position = 1"
    )
    start = await _read(env, mark="")
    assert (start["asked"], start["after"], start["cut"]) == (None, "1", "3")
    assert start["handles"] == handles[1:] and start["observed_at"] is not None

    there = await _read(env, after="3", mark=start["mark"])
    assert there["asked"] == {"after": "3", "mark": start["mark"]}
    assert (there["after"], there["handles"]) == ("3", [])
    assert there["mark"] == start["mark"]
    # The empty prefix is a place of every feed, and has no mark.
    first = await _read(env, after="0", mark="")
    assert (first["after"], first["handles"]) == ("0", handles)

    for after, mark in (
        ("3", str(uuid4())),
        ("3", ""),
        ("4", start["mark"]),
        ("2", start["mark"]),
        ("0", start["mark"]),
        ("9223372036854775807", start["mark"]),
    ):
        moved = await _read(env, after=after, mark=mark)
        assert moved["asked"] == {"after": after, "mark": mark or None}
        assert (moved["after"], moved["cut"]) == ("1", "3"), (after, mark)

    # Without the parameter: the form of the releases before marks.
    today = await env.client.get(PATH, params={"after": "2"})
    assert set(today.json()) == {
        "issuer",
        "after",
        "cut",
        "handles",
        "observed_at",
        "signature",
    }
    assert (await env.client.get(PATH, params={"after": "4"})).status_code == 422
    assert (await env.client.get(PATH, params={"mark": "x"})).status_code == 422


@pytest.mark.asyncio
async def test_ends_from_before_the_marks_have_one_each_and_count_as_recent(
    test_db_factory, tmp_path
):
    for path in AWID_MIGRATION_DIRECTORY.glob("*.sql"):
        if path.name < "013_":
            shutil.copyfile(path, tmp_path / path.name)
    database = await test_db_factory.create_db(suffix="standing_feed_marks")
    url = database.config.get_dsn()
    pool = await AsyncDatabaseManager.create_shared_pool(
        DatabaseConfig(connection_string=url, min_connections=1, max_connections=2)
    )
    try:
        db = AsyncDatabaseManager(pool=pool, schema="awid")
        await db.execute('CREATE SCHEMA IF NOT EXISTS "awid"')
        await AsyncMigrationManager(
            db,
            migrations_path=str(tmp_path),
            module_name="awid-service",
            migrations_table="schema_migrations",
        ).apply_pending_migrations()
        # unreachable-state: ends of a registry from before the marks.
        await db.execute(
            "INSERT INTO {{tables.standing_feed_entries}} (position, handle)"
            " SELECT n, uuid_send(gen_random_uuid()) FROM generate_series(1, 5) n"
        )
    finally:
        await pool.close()
    async with running_registry(url) as registry:
        ends = await registry.db.fetch_one(
            "SELECT count(DISTINCT mark) AS marks,"
            " count(*) FILTER (WHERE appended_at > now() - interval '1 hour') AS recent"
            " FROM {{tables.standing_feed_entries}}"
        )
    assert (ends["marks"], ends["recent"]) == (5, 5)
