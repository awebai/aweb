"""Real AWID and the real aweb app in one process, joined by a published team-server record.

The naapp clients of this server's app API (aweb_naapp.runtime) are driven
against it here. AWID's real routes run on their own real database; the aweb
app runs this server's real routes, verifier and writers on the test database.
A client reaches aweb only through team-server discovery: the team's
``aweb.team-server/1`` record, signed by its team key and stored in AWID.

aweb listens as a team-server site: TLS on this host's private address, reached
through the naapp clients' own egress guard, as an operator's team server is.
Behind the listener, and in front of AWID, an in-process ASGI transport records
the requests it carries. A test may set ``fault`` to change a response after the
real handler produced it, ``down`` to make the service unreachable, or
``delay`` to hold each response that many seconds, so the
code under test, the routes and the databases all stay real.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
import pytest_asyncio
from awid.ratelimit import NoOpRateLimiter
from awid.signing import sign_message
from awid.team_server_record import record_signing_bytes
from awid_service.db import AwidDatabaseInfra
from awid_service.main import mount_registry
from awid_service.testing import Registry, ServiceTransport as ServiceTransport
from awid_service.testing_templates import fresh_test_database_pool
from redis.asyncio import Redis
from fastapi import FastAPI
from nacl.signing import SigningKey

from awid.did import did_from_public_key
from awid.external_authority import DNSLookup
from aweb.routes.app_hooks import router as app_hooks_router
from aweb.routes.apps import router as apps_router
from aweb_naapp.runtime.operator_egress import OperatorNetworkSettings
from aweb_naapp.runtime.team_auth import AWIDTeamCache
from aweb_naapp.runtime.team_server import TeamServerDirectory, TeamServerReach
from aweb_naapp_testing.team_server_site import TeamServerSite, team_server_site
from tests.test_app_events_http import _build_events_app, _seed_team_and_agent

REGISTRY_URL = "https://registry.example"
# A second name of the stack's aweb, as a team that moves its server names it.
MOVED_NAME = "aweb.moved.example"


class NoSuchDomain:
    """What the DNS answers for the stack's domains, which do not exist. An app
    asks it at a team's first sight, and a test may run where no DNS answers."""

    async def lookup_txt(self, name: str) -> DNSLookup:
        return DNSLookup("nxdomain")


@dataclass
class RealStack:
    aweb_db: object
    awid_db: object
    awid_registry: Registry
    awid: ServiceTransport
    aweb: ServiceTransport
    service_token: str
    # Where aweb listens: TLS on this host's private address, behind which
    # ``aweb`` records and faults every request.
    site: TeamServerSite

    @property
    def aweb_url(self) -> str:
        return self.site.origin

    @property
    def moved_url(self) -> str:
        return f"https://{MOVED_NAME}:{self.site.tls.port}"

    async def add_team(self, team_id: str) -> SigningKey:
        """Create the team in AWID and in aweb; returns its team key."""
        team_key = SigningKey.generate()
        await self.awid_registry.add_team(
            team_id, did_from_public_key(bytes(team_key.verify_key))
        )
        await _seed_team_and_agent(self.aweb_db, team_id=team_id)
        return team_key

    async def publish_server(
        self,
        team_id: str,
        team_key: SigningKey,
        *,
        server_url: str | None = None,
        issued_at: datetime | None = None,
    ) -> None:
        """Publish the team's aweb.team-server/1 record through AWID's own route."""
        name, domain = team_id.split(":", 1)
        record = {
            "v": 1,
            "type": "aweb.team-server",
            "team_id": team_id,
            "team_did_key": did_from_public_key(bytes(team_key.verify_key)),
            "server_url": server_url or self.aweb_url,
            "issued_at": (issued_at or datetime.now(timezone.utc)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        body = {
            "record": record,
            "signature": sign_message(bytes(team_key), record_signing_bytes(record)),
        }
        async with httpx.AsyncClient(transport=self.awid) as client:
            response = await client.put(
                f"{REGISTRY_URL}/v1/namespaces/{domain}/teams/{name}/server", json=body
            )
        response.raise_for_status()

    def directory(
        self,
        *,
        clock: Callable[[], float] | None = None,
        ttl_seconds: int | None = None,
    ) -> TeamServerDirectory:
        """Team-server discovery against the stack's AWID."""

        async def no_registry_override(domain: str) -> str | None:
            return None

        team_cache = AWIDTeamCache(
            registry_url=REGISTRY_URL,
            ttl_seconds=60,
            service_token=self.service_token,
            transport=self.awid,
            txt_resolver=NoSuchDomain(),
        )
        options: dict = {} if clock is None else {"clock": clock}
        if ttl_seconds is not None:
            options["ttl_seconds"] = ttl_seconds
        return TeamServerDirectory(
            team_cache=team_cache,
            transport=self.awid,
            registry_override=no_registry_override,
            **options,
        )

    def team_server_reach(
        self, *, internal_origins: frozenset[str] | None = None
    ) -> TeamServerReach:
        """Reads of the stack's aweb through the app's egress guard: the
        operator's own servers (by default the stack's aweb), listed as such
        inside a network of exactly the site's address."""
        settings = OperatorNetworkSettings(
            **{
                **self.site.settings(),
                "team_server_internal_origins": internal_origins
                if internal_origins is not None
                else frozenset({self.aweb_url}),
            }
        )
        egress = self.site.egress(settings)
        return TeamServerReach(egress=egress.egress, internal=egress.team_servers)


@pytest_asyncio.fixture
async def real_stack_registry_pool(monkeypatch):
    async with fresh_test_database_pool("aweb_real_stack_awid") as (config, pool):
        monkeypatch.setenv("AWID_DATABASE_URL", config.get_dsn())
        yield pool


@pytest_asyncio.fixture
async def real_stack(
    aweb_cloud_db, real_stack_registry_pool, tmp_path_factory
) -> AsyncIterator[RealStack]:
    service_token = os.environ["AWID_SERVICE_TOKEN"]
    infra = AwidDatabaseInfra(schema="awid")
    await infra.initialize(shared_pool=real_stack_registry_pool, run_migrations=True)
    awid_app = FastAPI()
    mount_registry(awid_app)
    registry_redis = Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    awid_app.state.redis = registry_redis
    awid_app.state.db = infra
    awid_app.state.rate_limiter = NoOpRateLimiter()
    awid_app.state.awid_service_token = service_token
    # Its public origin, which covering controller signatures name.
    awid_app.state.awid_public_origins = (REGISTRY_URL,)
    awid_db = infra.get_manager("aweb")
    awid = ServiceTransport(awid_app)
    awid_registry = Registry(app=awid_app, db=awid_db, transport=awid)

    try:
        async with team_server_site(
            tmp_path_factory.mktemp("real-stack-aweb"), also_names=(MOVED_NAME,)
        ) as site:
            aweb_app = _build_events_app(
                aweb_cloud_db.aweb_db, public_origin=site.origin
            )
            aweb_app.include_router(apps_router)
            aweb_app.include_router(app_hooks_router)
            aweb = ServiceTransport(aweb_app)
            site.serve_transport(aweb)
            yield RealStack(
                aweb_db=aweb_cloud_db.aweb_db,
                awid_db=awid_db,
                awid_registry=awid_registry,
                awid=awid,
                aweb=aweb,
                service_token=service_token,
                site=site,
            )
    finally:
        try:
            await awid_registry.aclose()
        finally:
            await registry_redis.aclose()
            await infra.close()
