from __future__ import annotations

import os
import base64
import hashlib
import json
from contextlib import asynccontextmanager, contextmanager
from types import SimpleNamespace

import anyio.lowlevel
import httpx
from redis.asyncio import Redis
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from awid.did import did_from_public_key, generate_keypair
from awid.signing import canonical_json_bytes, sign_message
from awid.dns_verify import DnsRecordAbsentError, DomainAuthority
from awid.ratelimit import RedisFixedWindowRateLimiter
from awid.registry_auth import covering_request_headers

from awid_service.db import AwidDatabaseInfra
from awid_service.deps import get_domain_verifier
from awid_service.main import create_app
from awid_service.testing_dns import Zone, served
from awid_service.testing_templates import (
    AWID_MIGRATION_DIRECTORY,
    fresh_test_database_pool,
    migrated_test_database,
)

pytest_plugins = ("pgdbm.fixtures.conftest",)

os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("AWID_LOG_JSON", "false")
os.environ.setdefault("AWID_RATE_LIMIT_BACKEND", "redis")
os.environ.setdefault("AWID_DATABASE_URL", "postgresql://unused/test")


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


class FakeRedis:
    def __init__(self) -> None:
        self.eval_calls: list[tuple[tuple, tuple]] = []
        self._counts: dict[str, int] = {}

    async def ping(self) -> bool:
        return True

    async def eval(self, script, numkeys, key, ttl):
        self.eval_calls.append(((script, numkeys, key, ttl), ()))
        if "DECR" in script:
            if key not in self._counts:
                return 0
            self._counts[key] -= 1
            return self._counts[key]
        current = self._counts.get(key, 0) + 1
        self._counts[key] = current
        return current

    async def aclose(self) -> None:
        return None


@pytest.fixture
def fake_redis() -> FakeRedis:
    return FakeRedis()


@pytest.fixture
def controller_identity():
    signing_key, public_key = generate_keypair()
    return signing_key, did_from_public_key(public_key)


@pytest.fixture
def fake_domain_verifier(controller_identity):
    _signing_key, did_key = controller_identity

    async def _verify_domain(domain: str) -> DomainAuthority:
        return DomainAuthority(
            controller_did=did_key,
            registry_url="https://api.awid.ai",
            dns_name=f"_awid.{domain}",
        )

    return _verify_domain


@pytest.fixture(autouse=True)
def _public_origins(monkeypatch):
    """The origin the test clients write to, set as a deployment sets it."""
    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", "http://testserver")


@pytest_asyncio.fixture
async def shared_test_pool():
    async with fresh_test_database_pool("awid_service") as (_, pool):
        yield pool


@asynccontextmanager
async def _awid_db_infra(pool, *, run_migrations):
    infra = AwidDatabaseInfra(schema="awid")
    try:
        await infra.initialize(shared_pool=pool, run_migrations=run_migrations)
        yield infra
    finally:
        await infra.close()


@pytest_asyncio.fixture
async def awid_db_infra(shared_test_pool):
    async with _awid_db_infra(shared_test_pool, run_migrations=True) as infra:
        yield infra


@pytest_asyncio.fixture(scope="session")
async def awid_database_template():
    async def migrate(pool):
        async with _awid_db_infra(pool, run_migrations=True):
            pass

    modules = (("awid-service", AWID_MIGRATION_DIRECTORY),)
    async with migrated_test_database("awid", modules, migrate) as template:
        yield template


@pytest_asyncio.fixture
async def cloned_awid_db_infra(awid_database_template):
    async with awid_database_template.clone() as pool:
        async with _awid_db_infra(pool, run_migrations=False) as infra:
            yield infra


@pytest_asyncio.fixture
async def client(awid_db_infra, fake_redis, fake_domain_verifier):
    app = create_app(db_infra=awid_db_infra, redis=fake_redis)
    app.dependency_overrides[get_domain_verifier] = lambda: fake_domain_verifier
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as test_client:
            yield test_client


@contextmanager
def dns_record_removed(client):
    """Neither the domain nor an ancestor has an _awid record, as a deletion requires."""

    async def _no_record(domain: str) -> DomainAuthority:
        raise DnsRecordAbsentError(f"No TXT records found for _awid.{domain}")

    overrides = client._transport.app.dependency_overrides
    before = overrides[get_domain_verifier]
    overrides[get_domain_verifier] = lambda: _no_record
    try:
        yield
    finally:
        overrides[get_domain_verifier] = before


class controller_auth(httpx.Auth):
    """Signs the request being sent, as the registry client signs one.

    ``extra`` are the operation's claims; ``parent`` is the (key, operation,
    claims) of a parent namespace's authorization of the same request.
    """

    requires_request_body = True

    def __init__(self, signing_key, *, domain, operation, parent=None, **extra):
        self._signatures = [(signing_key, operation, extra, False)]
        if parent is not None:
            self._signatures.append((*parent, True))
        self._domain = domain

    def auth_flow(self, request):
        for signing_key, operation, claims, parent in self._signatures:
            request.headers.update(
                covering_request_headers(
                    signing_key,
                    registry_url=f"{request.url.scheme}://{request.url.netloc.decode()}",
                    method=request.method,
                    path=request.url.raw_path.decode(),
                    body=request.content,
                    domain=self._domain,
                    operation=operation,
                    claims=claims,
                    parent=parent,
                )
            )
        yield request


class misattributed_auth(controller_auth):
    """A controller's signature presented as ``claimed_did``'s."""

    def __init__(self, signing_key, claimed_did, **request):
        super().__init__(signing_key, **request)
        self._claimed_did = claimed_did

    def auth_flow(self, request):
        for signed in super().auth_flow(request):
            signature = signed.headers["Authorization"].split(" ")[2]
            signed.headers["Authorization"] = f"DIDKey {self._claimed_did} {signature}"
            yield signed


class ManualClock:
    """A settable UTC clock for the identity tree's post-lock witness times."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def manual_clock() -> ManualClock:
    return ManualClock(datetime(2026, 10, 26, 0, 0, 0, tzinfo=timezone.utc))


@pytest_asyncio.fixture
async def clocked_client(awid_db_infra, fake_redis, fake_domain_verifier, manual_clock):
    app = create_app(db_infra=awid_db_infra, redis=fake_redis)
    app.dependency_overrides[get_domain_verifier] = lambda: fake_domain_verifier
    app.state.id_tree_clock = manual_clock
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as test_client:
            test_client.app = app
            yield test_client


CONTROLLER_ORIGIN = "http://registry.test"
CONTROLLER_REQUEST_TYPE = "aweb.awid-controller-request"


def controller_keypair():
    key, public = generate_keypair()
    return key, did_from_public_key(public)


def controller_request_headers(
    key,
    did,
    claims,
    method,
    path,
    body=b"",
    *,
    covering=True,
    overrides=None,
    parent=False,
):
    timestamp = datetime.now(timezone.utc).isoformat()
    payload = {**claims, "timestamp": timestamp}
    if covering:
        payload.update(
            v=2,
            type=CONTROLLER_REQUEST_TYPE,
            aud=CONTROLLER_ORIGIN,
            method=method,
            path=path,
            body_sha256=hashlib.sha256(body).hexdigest(),
        )
    payload.update(overrides or {})
    canonical = canonical_json_bytes(payload)
    prefix = "X-AWEB-Parent-" if parent else "X-AWEB-"
    result = {
        "X-AWEB-Parent-Authorization"
        if parent
        else "Authorization": f"DIDKey {did} {sign_message(key, canonical)}",
        prefix + "Timestamp": timestamp,
    }
    if covering:
        result[prefix + "Signed-Payload"] = (
            base64.urlsafe_b64encode(canonical).rstrip(b"=").decode()
        )
    return result


async def send_controller_request(
    env, method, path, claims, body=None, *, signer=None, covering=True, overrides=None
):
    content = (
        json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
        if body is not None
        else b""
    )
    key, did = signer or env.controller
    signed = controller_request_headers(
        key, did, claims, method, path, content, covering=covering, overrides=overrides
    )
    return await env.client.request(
        method,
        path,
        content=content,
        headers={**signed, "Content-Type": "application/json"},
    )


class _OwnCounters(RedisFixedWindowRateLimiter):
    """The real limiter, every counter under ``prefix``: a signer such as
    ``namespace:local`` is the same in every test, so its counter is not the
    test's own."""

    def __init__(self, *, redis, prefix):
        super().__init__(redis=redis)
        self._prefix = prefix

    async def hit(self, *, key, **window):
        return await super().hit(key=f"{self._prefix}:{key}", **window)

    async def release(self, *, key, **window):
        await super().release(key=f"{self._prefix}:{key}", **window)


@pytest_asyncio.fixture
async def controller_app(awid_db_infra):
    # Real limiter, counting under this fixture's own address; remove only its keys.
    ip = "127." + ".".join(str(n) for n in os.urandom(3))
    async with Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    ) as redis:
        await redis.ping()
        app = create_app(
            db_infra=awid_db_infra,
            redis=redis,
            rate_limiter=_OwnCounters(redis=redis, prefix=ip),
        )
        app.state.awid_public_origins = (CONTROLLER_ORIGIN,)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=(ip, 12345)),
                base_url=CONTROLLER_ORIGIN,
            ) as client:
                env = SimpleNamespace(
                    app=app,
                    client=client,
                    db=awid_db_infra.get_manager(),
                    controller=controller_keypair(),
                    team=controller_keypair(),
                )
                response = await send_controller_request(
                    env,
                    "POST",
                    "/v1/namespaces",
                    {"domain": "local", "operation": "register"},
                    {"domain": "local"},
                )
                assert response.status_code == 200, response.text
                response = await send_controller_request(
                    env,
                    "POST",
                    "/v1/namespaces/local/teams",
                    {
                        "domain": "local",
                        "operation": "create_team",
                        "name": "base",
                        "team_did_key": env.team[1],
                    },
                    {
                        "name": "base",
                        "team_did_key": env.team[1],
                        "visibility": "public",
                    },
                )
                assert response.status_code == 200, response.text
                try:
                    yield env
                finally:
                    owned = [
                        key async for key in redis.scan_iter(match=f"aweb:rl:*:{ip}:*")
                    ]
                    if owned:
                        await redis.delete(*owned)


@pytest.hookimpl(wrapper=True, trylast=True)
def pytest_runtest_teardown(item):
    """Let go of what a finished test's event loop holds.

    anyio keeps a record for each loop. The record refers to the loop, so it outlives it,
    and it holds the app of a test whose setup used a thread. Held apps make every full garbage
    collection longer, up to seconds.
    """
    result = yield
    for loop in list(anyio.lowlevel._run_vars):
        if loop.is_closed():
            del anyio.lowlevel._run_vars[loop]
    return result
