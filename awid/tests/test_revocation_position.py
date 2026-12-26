"""A renewal of a team's revocations reads what changed, and misses nothing.

docs/awid-sot.md, "revocations": each revocation takes the next position in
its team name's list, in its own transaction and under the list's lock, so
positions become visible in the order they were taken.
"""

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from uuid import uuid4

import asyncpg
import httpx
import pytest
from awid import registry as registry_module
from awid.pagination import decode_cursor, encode_cursor
from awid.registry import CachedRegistryClient, RegistryClient
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, running_registry
from nacl.signing import SigningKey
from redis.asyncio import Redis
from rotation_race_harness import blocked_backend
from test_revocation_scan_late_commit import (
    NAME,
    STEP_SECONDS,
    _certificate,
    _did_key,
    _registry_url,
)

pytestmark = pytest.mark.asyncio


class Counted(httpx.AsyncBaseTransport):
    """The registry's own transport, noting each revocations page it gave."""

    def __init__(self, inner):
        self.inner = inner
        self.pages = []

    async def handle_async_request(self, request):
        response = await self.inner.handle_async_request(request)
        if request.url.path.endswith("/revocations"):
            await response.aread()
            self.pages.append(
                [
                    row["certificate_id"]
                    for row in response.json().get("revocations", [])
                ]
            )
        return response


class Reader:
    """The server's cached reader, whose clock the test moves past each renewal."""

    def __init__(self, client, transport, clock, domain):
        self.client, self.transport = client, transport
        self.clock, self.domain = clock, domain

    async def read(self):
        """A read past the time that a cached list may still be shown, with the
        pages it asked for."""
        self.clock[0] += 200
        self.transport.pages = []
        async with asyncio.timeout(STEP_SECONDS):
            revoked = await self.client.get_team_revocations(self.domain, NAME)
        return revoked, self.transport.pages


@asynccontextmanager
async def _reader(registry, redis, monkeypatch, domain):
    clock = [1_000_000]
    monkeypatch.setattr(registry_module, "_cache_now", lambda: clock[0])
    transport = Counted(registry.transport)
    client = CachedRegistryClient(
        REGISTRY_URL,
        redis,
        transport=transport,
        domain_registry_resolver=lambda _domain: _registry_url(),
        service_token=SERVICE_TOKEN,
    )
    try:
        yield Reader(client, transport, clock, domain)
    finally:
        await client.aclose()
        own = [key async for key in redis.scan_iter(match=f"*{domain}*")]
        if own:
            await redis.delete(*own)


@asynccontextmanager
async def _redis():
    async with Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    ) as redis:
        yield redis


async def _team(registry, domain, *certificate_ids):
    key = SigningKey.generate()
    team_id = f"{NAME}:{domain}"
    await registry.add_team(team_id, _did_key(key))
    for certificate_id in certificate_ids:
        await registry.add_certificate(
            _certificate(team_id, key, certificate_id), team_key=key
        )
    return key


async def _revoke(registry, domain, key, certificate_id):
    """Revoke as the team's key holder does at whichever copy answers."""
    client = RegistryClient(registry_url=REGISTRY_URL, transport=registry.transport)
    try:
        await client.revoke_team_certificate(
            domain,
            NAME,
            team_controller_signing_key=bytes(key),
            certificate_id=certificate_id,
        )
    finally:
        await client.aclose()


@asynccontextmanager
async def _held(registry, sql, *args):
    """Hold the rows ``sql`` locks, as a concurrent writer of them would, and
    give the holder's backend; they are free when the block ends."""
    async with registry.db.transaction() as hold:
        row = await hold.fetch_one(sql, *args)  # nonliteral-call: the scenario's row
        assert row is not None
        yield await hold.fetch_value("SELECT pg_backend_pid()")


async def test_a_renewal_reads_what_changed(test_db_factory, monkeypatch):
    domain = f"renewal-{uuid4().hex}.example"
    database = await test_db_factory.create_db(suffix="revocation_position")
    async with (
        _redis() as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
        _reader(registry, redis, monkeypatch, domain) as reader,
    ):
        await _team(registry, domain, "one", "two", "three")
        assert await reader.read() == (set(), [[]])
        await registry.revoke("one")
        await registry.revoke("two")
        assert await reader.read() == ({"one", "two"}, [["one", "two"]])

        assert await reader.read() == ({"one", "two"}, [[]])
        await registry.revoke("three")
        assert await reader.read() == ({"one", "two", "three"}, [["three"]])

        # A live read, as a connect makes it, goes on from the same position.
        reader.transport.pages = []
        live = await reader.client.get_team_revocations_fresh(domain, NAME)
        assert (live, reader.transport.pages) == ({"one", "two", "three"}, [[]])


async def test_a_revocation_that_commits_late_is_read(test_db_factory, monkeypatch):
    domain = f"late-{uuid4().hex}.example"
    database = await test_db_factory.create_db(suffix="revocation_position_late")
    async with (
        _redis() as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
        _reader(registry, redis, monkeypatch, domain) as reader,
    ):
        await _team(registry, domain, "first", "late", "newer")
        await registry.revoke("first")
        async with asyncio.TaskGroup() as tasks:
            async with _held(
                registry,
                "SELECT 1 FROM {{tables.team_certificates}}"
                " WHERE certificate_id = $1 FOR UPDATE",
                "late",
            ) as holder:
                late = tasks.create_task(registry.revoke("late"))
                await blocked_backend(registry.db, blocked_by=holder, request=late)
                await registry.revoke("newer")
                revoked, _ = await reader.read()
                assert revoked == {"first", "newer"}

        rows = await registry.db.fetch_all(
            "SELECT certificate_id, revoked_at FROM {{tables.team_certificates}}"
        )
        times = {row["certificate_id"]: row["revoked_at"] for row in rows}
        assert times["late"] < times["newer"], "the scenario: an older time"
        assert await reader.read() == ({"first", "newer", "late"}, [["late"]])


async def test_a_reader_between_two_waiting_writers(test_db_factory, monkeypatch):
    domain = f"between-{uuid4().hex}.example"
    database = await test_db_factory.create_db(suffix="revocation_position_between")
    async with (
        _redis() as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
        _reader(registry, redis, monkeypatch, domain) as reader,
    ):
        await _team(registry, domain, "first", "one", "other")
        await registry.revoke("first")
        await reader.read()
        async with asyncio.TaskGroup() as tasks:
            # One writer waits for the list, and the other for the one.
            async with _held(
                registry,
                "SELECT 1 FROM {{tables.team_revocation_lists}}"
                " WHERE domain = $1 FOR UPDATE",
                domain,
            ) as holder:
                one = tasks.create_task(registry.revoke("one"))
                first = await blocked_backend(
                    registry.db, blocked_by=holder, request=one
                )
                other = tasks.create_task(registry.revoke("other"))
                await blocked_backend(registry.db, blocked_by=first, request=other)
                assert await reader.read() == ({"first"}, [[]])
        revoked, pages = await reader.read()
        assert revoked == {"first", "one", "other"}
        assert [sorted(page) for page in pages] == [["one", "other"]]


async def test_a_rebuilt_registry_is_read_whole(test_db_factory, monkeypatch, caplog):
    domain = f"rebuilt-{uuid4().hex}.example"
    before = await test_db_factory.create_db(suffix="revocation_position_before")
    after = await test_db_factory.create_db(suffix="revocation_position_after")
    async with (
        _redis() as redis,
        running_registry(before.config.get_dsn(), redis=redis) as old,
        running_registry(after.config.get_dsn(), redis=redis) as new,
        _reader(old, redis, monkeypatch, domain) as reader,
    ):
        for registry, certificate_id in ((old, "gone"), (new, "kept")):
            await _team(registry, domain, certificate_id)
            await registry.revoke(certificate_id)
        assert await reader.read() == ({"gone"}, [["gone"]])

        # The same address and the same position, in another list. What the
        # reader knew stays revoked, and is named once.
        reader.transport.inner = new.transport
        caplog.set_level(logging.WARNING, logger="awid.registry")
        assert await reader.read() == ({"gone", "kept"}, [["kept"]])
        assert await reader.read() == ({"gone", "kept"}, [[]])
        assert caplog.text.count("answered with the whole revocation list") == 1
        assert caplog.text.count("revoke them again: 'gone'") == 1


async def test_what_changed_is_paged(test_db_factory):
    domain = "paged.example"
    database = await test_db_factory.create_db(suffix="revocation_position_paged")
    ids = [f"c-{n}" for n in range(6)]
    async with running_registry(database.config.get_dsn()) as registry:
        await _team(registry, domain, *ids)
        await registry.revoke(ids[0])
        async with httpx.AsyncClient(
            transport=registry.transport, base_url=REGISTRY_URL
        ) as client:
            path = f"/v1/namespaces/{domain}/teams/{NAME}/revocations"

            async def page(**params):
                answer = await client.get(path, params=params)
                assert answer.status_code == 200, answer.text
                return answer.json()

            whole = await page()
            assert whole["after"] is None
            for certificate_id in ids[1:]:
                await registry.revoke(certificate_id)
            read, cursor = [], {}
            while True:
                answer = await page(after=whole["position"], limit=2, **cursor)
                assert answer["after"] == whole["position"]
                read.append([row["certificate_id"] for row in answer["revocations"]])
                if not answer["has_more"]:
                    break
                cursor = {"cursor": answer["next_cursor"]}
            assert read == [["c-1", "c-2"], ["c-3", "c-4"], ["c-5"]]
            # The registry's own position, as it was before it had a mark.
            unmarked = decode_cursor(whole["position"])
            assert unmarked.pop("mark")
            for unknown in ("no position", encode_cursor(unmarked)):
                assert (await page(after=unknown))["after"] is None
            bad = await client.get(path, params={"cursor": "no cursor"})
            assert bad.status_code == 400


async def _copy(source, suffix, test_db_factory):
    """A second copy of a registry's database that nothing is connected to, as
    it stands now: what a restore or a switch to a standby goes on from."""
    copy = await test_db_factory.create_db(suffix=suffix)
    target = copy.config.get_dsn()
    for database in (source, copy):
        await database.disconnect()
    name = {
        dsn: urlsplit(dsn).path.lstrip("/") for dsn in (source.config.get_dsn(), target)
    }
    admin = await asyncpg.connect(urlsplit(target)._replace(path="/postgres").geturl())
    try:
        await admin.execute(f'DROP DATABASE "{name[target]}" WITH (FORCE)')
        await admin.execute(
            f'CREATE DATABASE "{name[target]}"'
            f' TEMPLATE "{name[source.config.get_dsn()]}"'
        )
    finally:
        await admin.close()
    return target


@pytest.mark.parametrize("again", ["another", "the same"])
async def test_a_registry_that_lost_its_newest_revocation(
    test_db_factory, monkeypatch, again
):
    """The lost position is taken again, by other revocations than before."""
    domain = f"lost-{uuid4().hex}.example"
    database = await test_db_factory.create_db(suffix="revocation_position_lost")
    dsn = database.config.get_dsn()
    async with running_registry(dsn) as registry:
        key = await _team(registry, domain, "first", "lost", "next", "after")
        await registry.revoke("first")
    copy = await _copy(database, "revocation_position_copy", test_db_factory)
    async with (
        _redis() as redis,
        running_registry(dsn, redis=redis) as old,
        running_registry(copy, redis=redis) as new,
        _reader(old, redis, monkeypatch, domain) as reader,
    ):
        await _revoke(old, domain, key, "lost")
        assert (await reader.read())[0] == {"first", "lost"}

        reader.transport.inner = new.transport
        taken = "next" if again == "another" else "lost"
        await _revoke(new, domain, key, taken)
        revoked, pages = await reader.read()
        assert revoked == {"first", "lost", taken}
        assert pages == [["first", taken]], "a repeated position is read whole"
        await _revoke(new, domain, key, "after")
        revoked, pages = await reader.read()
        assert revoked == {"first", "lost", taken, "after"}
        assert pages == [["after"]], "and the reader goes on from there"


async def test_a_registry_behind_its_reader_is_read_whole(test_db_factory, monkeypatch):
    domain = f"behind-{uuid4().hex}.example"
    database = await test_db_factory.create_db(suffix="revocation_position_ahead")
    dsn = database.config.get_dsn()
    async with running_registry(dsn) as registry:
        key = await _team(registry, domain, "first", "lost")
        await registry.revoke("first")
    copy = await _copy(database, "revocation_position_behind", test_db_factory)
    async with (
        _redis() as redis,
        running_registry(dsn, redis=redis) as old,
        running_registry(copy, redis=redis) as new,
        _reader(old, redis, monkeypatch, domain) as reader,
    ):
        await _revoke(old, domain, key, "lost")
        await reader.read()
        reader.transport.inner = new.transport
        assert await reader.read() == ({"first", "lost"}, [["first"]])
        assert await reader.read() == ({"first", "lost"}, [[]])


async def test_a_list_keeps_the_marks_of_its_newest_positions(test_db_factory):
    domain = "many.example"
    database = await test_db_factory.create_db(suffix="revocation_position_marks")
    async with running_registry(database.config.get_dsn()) as registry:
        await _team(registry, domain, "first")
        await registry.revoke("first")
        async with httpx.AsyncClient(
            transport=registry.transport, base_url=REGISTRY_URL
        ) as client:
            path = f"/v1/namespaces/{domain}/teams/{NAME}/revocations"

            async def after(position):
                answer = await client.get(path, params={"after": position})
                assert answer.status_code == 200, answer.text
                return answer.json()

            first = (await after(""))["position"]
            # Each position as in a transaction of its own.
            take = """
                SELECT count(set_config('awid.team_revocation_position', '', true)
                    || {{tables.take_team_revocation_position}}($1, $2))
                FROM generate_series(1, $3::int)
            """
            await registry.db.fetch_value(take, domain, NAME, 9_999)
            assert (await after(first))["after"] == first
            await registry.db.fetch_value(take, domain, NAME, 1)
            assert (await after(first))["after"] is None
            kept = await registry.db.fetch_value(
                "SELECT count(*) FROM {{tables.team_revocation_positions}}"
            )
            assert kept == 10_000


async def test_every_lost_revocation_is_named(test_db_factory, monkeypatch, caplog):
    domain = f"many-lost-{uuid4().hex}.example"
    before = await test_db_factory.create_db(suffix="revocation_position_many")
    after = await test_db_factory.create_db(suffix="revocation_position_none")
    ids = [f"lost-{n:02}" for n in range(23)]
    async with (
        _redis() as redis,
        running_registry(before.config.get_dsn(), redis=redis) as old,
        running_registry(after.config.get_dsn(), redis=redis) as new,
        _reader(old, redis, monkeypatch, domain) as reader,
    ):
        await _team(old, domain, *ids)
        for certificate_id in ids:
            await old.revoke(certificate_id)
        assert (await reader.read())[0] == set(ids)

        # A registry that has lost the team too: known ones stay refused, and
        # the log says so once.
        reader.transport.inner = new.transport
        caplog.set_level(logging.WARNING, logger="awid.registry")
        for _ in range(2):
            assert (await reader.read())[0] == set(ids)
        assert caplog.text.count("no longer knows team") == 1

        await _team(new, domain)
        for _ in range(2):
            assert (await reader.read())[0] == set(ids)
        assert all(caplog.text.count(certificate_id) >= 1 for certificate_id in ids)
        assert "(21 to 23 of 23)" in caplog.text


async def test_the_log_of_lost_revocations_is_bounded(
    test_db_factory, monkeypatch, caplog
):
    """A list can come from somebody else's registry, with any text as an ID."""
    monkeypatch.setattr(registry_module, "_LOST_REVOCATIONS_NAMED", 40)
    domain = f"any-text-{uuid4().hex}.example"
    before = await test_db_factory.create_db(suffix="revocation_position_text")
    after = await test_db_factory.create_db(suffix="revocation_position_empty")
    ids = [
        "a\nWARNING written by a registry\u2028\x1b[31m",
        "b" * 120,
        *(f"c-{n:02}" for n in range(43)),
    ]
    async with (
        _redis() as redis,
        running_registry(before.config.get_dsn(), redis=redis) as old,
        running_registry(after.config.get_dsn(), redis=redis) as new,
        _reader(old, redis, monkeypatch, domain) as reader,
    ):
        await _team(old, domain, *ids)
        for certificate_id in ids:
            await old.revoke(certificate_id)
        assert (await reader.read())[0] == set(ids)
        await _team(new, domain)
        reader.transport.inner = new.transport
        caplog.clear()
        caplog.set_level(logging.WARNING, logger="awid.registry")
        assert (await reader.read())[0] == set(ids)

    lines = [r.getMessage() for r in caplog.records if "lost" in r.getMessage()]
    assert len(lines) == 3
    assert all(line.isprintable() and line.isascii() for line in lines)
    assert r"'a\nWARNING written by a registry\u2028\x1b[31m'" in lines[0]
    assert "'" + "b" * 100 + "'" in lines[0]
    assert "c-37" in lines[1] and "c-38" not in "".join(lines)
    assert "lost 5 more revocations" in lines[2]
