"""Two real registries and the real aweb app: a team on one, its member's identity on the other.

docs/team-auth-envelope-v2.md, "Ordinary member standing": when the member's
nearest registered identity selects a different registry from its team, an
ordinary request carries the team statement and the ID statement, each checked
against its own registry's feed. Here the team lives at TEAM_ORIGIN and the
member's did:aw, address and ID certificate at ID_ORIGIN, the server's
configured registry. Each registry signs its own statements and feed with its
own key; the server discovers both keys and follows both feeds through its
real registry client. The clock is shared and settable, and followers sync on
demand, so feed application and freshness are decided by the test, not by
timing.
"""

from __future__ import annotations

import base64
import hashlib
import json
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
from nacl.signing import SigningKey
from redis.asyncio import Redis

from aweb.api import create_app
from aweb.db import DatabaseInfra
from aweb.mutation_hooks import create_mutation_handler
from aweb.outbox_recovery import stop_outbox_recovery
from aweb.standing_admission import StandingFeeds
from awid.did import did_from_public_key, did_key_from_signing_key, generate_keypair
from awid.id_certificates import encode_id_chain_header
from awid.member_standing import FeedFollower, RegistryFeedReader, verify_statement
from awid.ratelimit import MemoryFixedWindowRateLimiter
from awid.registry import RegistryClient
from awid.signing import canonical_json_bytes, sign_message
from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app as create_registry_app
from awid_service.standing_feed import StandingSigner
from awid_service.testing import FIXTURE_CLIENT_SECONDS, Registry, ServiceTransport
from test_id_chain_request_auth import ROOT, _signed_fixture_certificate
from test_messages_http import _encode_certificate, _make_certificate

TEAM_ORIGIN = "https://team-registry.test"
ID_ORIGIN = "https://id-registry.test"
AWEB_ORIGIN = "https://aweb.test"
ID_DOMAIN = "id.test"
SERVICE_TOKEN = "cross-issuer-tests-disposable-service-token"


class Clock:
    """One settable UTC clock for both registries and the server's feeds."""

    def __init__(self) -> None:
        self.offset = timedelta()

    def __call__(self) -> datetime:
        return datetime.now(timezone.utc) + self.offset

    def interval(self):
        # The verifiers' qualified time: exact, these tests model zero clock
        # uncertainty explicitly.
        from awid.standing_clock import TimeInterval

        moment = self()
        return TimeInterval(moment, moment, "exact test time")

    def advance(self, delta: timedelta) -> None:
        self.offset += delta


class OriginTransport(httpx.AsyncBaseTransport):
    """Deliver each registry request to the registry app at its origin."""

    def __init__(self, by_origin: dict[str, ServiceTransport]) -> None:
        self.by_origin = by_origin

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        origin = f"{request.url.scheme}://{request.url.host}"
        return await self.by_origin[origin].handle_async_request(request)


def _path_signed(seed: bytes, did_key: str, path: str) -> dict[str, str]:
    timestamp = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    return {
        "Authorization": f"DIDKey {did_key} {sign_message(seed, f'{timestamp}\nGET\n{path}'.encode())}",
        "X-AWEB-Timestamp": timestamp,
    }


@dataclass
class Member:
    seed: bytes
    did_key: str
    did_aw: str
    address: str
    alias: str
    certificate: str
    certificate_id: str
    agent_id: str = ""
    # The registered ID chain a global member presents (X-AWID-ID-Chain).
    id_chain: dict | None = None


@dataclass
class Stack:
    client: httpx.AsyncClient
    app: object
    db: object
    clock: Clock
    team_id: str
    team_key: SigningKey
    team_registry: Registry
    id_registry: Registry
    team_client: RegistryClient
    registry_client: RegistryClient
    feeds: StandingFeeds
    team_http: httpx.AsyncClient
    id_http: httpx.AsyncClient
    # Writes identities at ID_ORIGIN, whichever registry is the server's home.
    id_client: RegistryClient
    # The server's registry transport, by origin.
    routed: OriginTransport
    followers: dict[str, FeedFollower] = field(default_factory=dict)

    @property
    def team_domain(self) -> str:
        return self.team_id.split(":", 1)[1]

    # -- members -------------------------------------------------------------

    async def global_member(self, alias: str) -> Member:
        """A did:aw and its ID certificate at ID_ORIGIN, and a global team
        certificate at TEAM_ORIGIN.

        The team registry accepts a member address only from its own address
        table, so this member's certificate names no address.
        """
        key = SigningKey.generate()
        seed = bytes(key)
        did_key = did_from_public_key(bytes(key.verify_key))
        did_aw = (await self.id_client.register_did(did_key, seed)).did_aw
        certificate = _signed_fixture_certificate(
            "root-agent",
            domain=ID_DOMAIN,
            identity=did_aw,
            parent={"kind": "namespace", "id": ID_DOMAIN},
            issuer="root",
        )
        id_chain = {"v": 1, "type": "aweb.id-chain", "certificates": [certificate]}
        await self.id_client.register_id_certificate(
            id_chain,
            signer=lambda payload: (did_key, key.sign(payload).signature),
            expected_head=None,
            invitation_id=None,
        )
        member = await self._team_certificate(
            seed, did_key, alias, did_aw=did_aw, address=""
        )
        member.id_chain = id_chain
        return member

    async def local_member(self, alias: str) -> Member:
        """A local member with no registered identity: the team issuer covers it."""
        seed, _ = generate_keypair()
        return await self._team_certificate(
            seed, did_key_from_signing_key(seed), alias, did_aw="", address=""
        )

    async def _team_certificate(
        self, seed: bytes, did_key: str, alias: str, *, did_aw: str, address: str
    ) -> Member:
        name, domain = self.team_id.split(":", 1)
        certificate_id = f"cross-issuer-{uuid4().hex}"
        team_did = did_from_public_key(bytes(self.team_key.verify_key))
        fields = _make_certificate(
            bytes(self.team_key),
            team_did,
            did_key,
            team_id=self.team_id,
            alias=alias,
            identity_scope="global" if did_aw else "local",
            member_did_aw=did_aw,
            member_address=address,
            certificate_id=certificate_id,
        )
        certificate = _encode_certificate(fields)
        await self.team_client.register_team_certificate(
            domain,
            name,
            team_controller_signing_key=bytes(self.team_key),
            certificate_id=certificate_id,
            member_did_key=did_key,
            member_did_aw=did_aw,
            member_address=address,
            alias=alias,
            identity_scope=fields["identity_scope"],
            certificate=certificate,
        )
        return Member(
            seed, did_key, did_aw, address, alias, certificate, certificate_id
        )

    async def revoke_team_certificate(self, member: Member) -> None:
        name, domain = self.team_id.split(":", 1)
        await self.team_client.revoke_team_certificate(
            domain,
            name,
            team_controller_signing_key=bytes(self.team_key),
            certificate_id=member.certificate_id,
        )

    # -- statements ----------------------------------------------------------

    async def team_statement(self, member: Member) -> dict:
        name, domain = self.team_id.split(":", 1)
        path = (
            f"/v1/namespaces/{domain}/teams/{name}/certificates/{member.certificate_id}"
        )
        response = await self.team_http.get(
            path, headers=_path_signed(member.seed, member.did_key, path)
        )
        assert response.status_code == 200, response.text
        return response.json()["standing"]

    async def id_statement(self, member: Member) -> dict:
        path = f"/v1/did/{member.did_aw}/full"
        response = await self.id_http.get(
            path, headers=_path_signed(member.seed, member.did_key, path)
        )
        assert response.status_code == 200, response.text
        return response.json()["standing"]

    # -- feeds ---------------------------------------------------------------

    async def follow(self, issuer: str, statement: dict) -> FeedFollower:
        """Start following ``issuer`` from a verified statement's cut."""
        follower = self.followers.get(issuer)
        if follower is None:
            follower = FeedFollower(
                issuer=issuer,
                reader=RegistryFeedReader(self.registry_client, issuer),
                clock=self.clock.interval,
            )
            self.followers[issuer] = follower
            self.feeds.add(follower)
            await follower.sync_once()
        if follower.view.resume_after() is None:
            registry_key, _ = follower.view.key_generation()
            checked = verify_statement(
                statement,
                issuer=issuer,
                registry_key=registry_key,
                certificate_fingerprint=statement["certificate_sha256"],
                member_did_key=statement["member_did_key"],
            )
            follower.anchor(checked)
        await follower.sync_once()
        return follower

    async def sync(self) -> None:
        for follower in self.followers.values():
            await follower.sync_once()

    # -- requests to aweb ----------------------------------------------------

    def headers(
        self,
        member: Member,
        *,
        method: str,
        path: str,
        body: bytes = b"",
        standing: list | None = None,
    ) -> dict[str, str]:
        # The request's own time is real: the shared clock moves only what
        # the registries issue and what the feeds decide.
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = {
            "v": 2,
            "aud": AWEB_ORIGIN,
            "method": method,
            "path": path,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "timestamp": timestamp,
            "team_id": self.team_id,
        }
        if standing is not None:
            payload["standing"] = standing
        canonical = canonical_json_bytes(payload)
        return {
            "Authorization": f"DIDKey {member.did_key} {sign_message(member.seed, canonical)}",
            "X-AWEB-Timestamp": timestamp,
            "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(canonical)
            .rstrip(b"=")
            .decode(),
            "X-AWID-Team-Certificate": member.certificate,
            "User-Agent": "aw/1.36.44 (test/test)",
        }

    async def connect(
        self, member: Member, *, standing: list | None = None, chain: bool = False
    ):
        """POST /v1/connect; ``chain`` carries the member's registered ID chain."""
        body = json.dumps({"agent_type": "agent"}).encode()
        carried = (
            {"X-AWID-ID-Chain": encode_id_chain_header(member.id_chain)}
            if chain
            else {}
        )
        response = await self.client.post(
            "/v1/connect",
            content=body,
            headers={
                **self.headers(
                    member,
                    method="POST",
                    path="/v1/connect",
                    body=body,
                    standing=standing,
                ),
                "Content-Type": "application/json",
                **carried,
            },
        )
        if response.status_code == 200:
            member.agent_id = response.json()["agent_id"]
        return response

    async def get_team(self, member: Member, standing: list | None):
        return await self.client.get(
            "/v1/team",
            headers=self.headers(
                member, method="GET", path="/v1/team", standing=standing
            ),
        )

    async def row(self, member: Member):
        return await self.db.fetch_one(
            "SELECT * FROM {{tables.agents}} "
            "WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL",
            self.team_id,
            member.did_key,
        )


async def _registry(shared_test_pool, redis, *, schema: str, origin: str, clock: Clock):
    infra = AwidDatabaseInfra(schema=schema)
    await infra.initialize(shared_pool=shared_test_pool, run_migrations=True)
    app = create_registry_app(
        db_infra=infra, redis=redis, rate_limiter=MemoryFixedWindowRateLimiter()
    )
    app.state.awid_public_origins = (origin,)
    seed, _ = generate_keypair()
    app.state.standing_signer = StandingSigner(
        origin, seed, did_key_from_signing_key(seed)
    )
    app.state.id_tree_clock = clock
    return infra, app


@asynccontextmanager
async def cross_issuer_stack(
    shared_test_pool,
    redis_url: str,
    *,
    home: str = ID_ORIGIN,
    team_visibility: str = "public",
):
    """A team at TEAM_ORIGIN, identities at ID_ORIGIN, and the aweb app between them.

    ``home`` is the server's configured registry: ID_ORIGIN by default, or
    TEAM_ORIGIN for a home team whose members' identities are registered at
    another registry.
    """
    clock = Clock()
    async with Redis.from_url(redis_url, decode_responses=True) as redis:
        aweb_db = DatabaseInfra()
        await aweb_db.initialize(shared_pool=shared_test_pool, run_migrations=True)
        team_infra, team_app = await _registry(
            shared_test_pool,
            redis,
            schema="xi_team_registry",
            origin=TEAM_ORIGIN,
            clock=clock,
        )
        id_infra, id_app = await _registry(
            shared_test_pool,
            redis,
            schema="xi_id_registry",
            origin=ID_ORIGIN,
            clock=clock,
        )
        async with (
            team_app.router.lifespan_context(team_app),
            id_app.router.lifespan_context(id_app),
        ):
            team_transport = ServiceTransport(team_app)
            id_transport = ServiceTransport(id_app)
            routed = OriginTransport(
                {TEAM_ORIGIN: team_transport, ID_ORIGIN: id_transport}
            )
            team_registry = Registry(
                app=team_app,
                db=team_infra.get_manager(),
                transport=team_transport,
                registry_url=TEAM_ORIGIN,
            )
            id_registry = Registry(
                app=id_app,
                db=id_infra.get_manager(),
                transport=id_transport,
                registry_url=ID_ORIGIN,
            )
            team_http = httpx.AsyncClient(
                transport=team_transport, base_url=TEAM_ORIGIN
            )
            id_http = httpx.AsyncClient(transport=id_transport, base_url=ID_ORIGIN)
            team_domain = f"team-{uuid4().hex[:12]}.test"
            team_id = f"crew:{team_domain}"
            team_key = SigningKey.generate()
            await team_registry.add_team(
                team_id,
                did_from_public_key(bytes(team_key.verify_key)),
                visibility=team_visibility,
            )
            await id_registry.ensure_namespace(
                domain=ID_DOMAIN, controller=bytes.fromhex(ROOT["seed_hex"])
            )

            async def authority(domain):
                registry = team_registry if domain == team_domain else id_registry
                return await registry.namespace_authority(domain)

            async def registry_for(domain):
                return TEAM_ORIGIN if domain == team_domain else ID_ORIGIN

            registry_client = RegistryClient(
                registry_url=home,
                transport=routed,
                service_token=SERVICE_TOKEN,
                domain_verifier=authority,
                domain_registry_resolver=registry_for,
                timeout_seconds=FIXTURE_CLIENT_SECONDS,
            )
            id_client = (
                registry_client
                if home == ID_ORIGIN
                else RegistryClient(
                    registry_url=ID_ORIGIN,
                    transport=id_transport,
                    service_token=SERVICE_TOKEN,
                    domain_verifier=id_registry.namespace_authority,
                    timeout_seconds=FIXTURE_CLIENT_SECONDS,
                )
            )
            team_client = RegistryClient(
                registry_url=TEAM_ORIGIN,
                transport=team_transport,
                service_token=SERVICE_TOKEN,
                domain_verifier=team_registry.namespace_authority,
                timeout_seconds=FIXTURE_CLIENT_SECONDS,
            )
            app = create_app()
            app.state.db = aweb_db
            app.state.redis = redis
            app.state.awid_registry_client = registry_client
            app.state.public_origin = AWEB_ORIGIN
            app.state.on_mutation = create_mutation_handler(redis, aweb_db)
            feeds = StandingFeeds(clock=clock.interval)
            app.state.standing_feeds = feeds
            try:
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url=AWEB_ORIGIN
                ) as client:
                    yield Stack(
                        client=client,
                        app=app,
                        db=aweb_db.get_manager("aweb"),
                        clock=clock,
                        team_id=team_id,
                        team_key=team_key,
                        team_registry=team_registry,
                        id_registry=id_registry,
                        team_client=team_client,
                        registry_client=registry_client,
                        feeds=feeds,
                        team_http=team_http,
                        id_http=id_http,
                        id_client=id_client,
                        routed=routed,
                    )
            finally:
                await stop_outbox_recovery(app)
                await feeds.aclose()
                await team_http.aclose()
                await id_http.aclose()
                await registry_client.aclose()
                if id_client is not registry_client:
                    await id_client.aclose()
                await team_client.aclose()
                await team_registry.aclose()
                await id_registry.aclose()
        await team_infra.close()
        await id_infra.close()
        await aweb_db.close()
