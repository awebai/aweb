"""A renewal of a team's revocations reads what changed, and misses nothing.

docs/awid-sot.md, "revocations": each revocation takes the next position in
its team name's list, in its own transaction and under the list's lock, so
positions become visible in the order they were taken.
"""

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from uuid import uuid4

import httpx
import pytest
from awid import registry as registry_module
from awid.registry import CachedRegistryClient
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
                [row["certificate_id"] for row in response.json()["revocations"]]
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

        # The same address and the same position, in another list.
        reader.transport.inner = new.transport
        caplog.set_level(logging.WARNING, logger="awid.registry")
        assert await reader.read() == ({"kept"}, [["kept"]])
        assert await reader.read() == ({"kept"}, [[]])
        assert caplog.text.count("answered with the whole revocation list") == 1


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
            unknown = await client.get(path, params={"after": "no position"})
            assert unknown.status_code == 400
