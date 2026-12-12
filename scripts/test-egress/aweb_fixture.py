#!/usr/bin/env python3
"""Real aweb/AWID command-test stack on disposable PostgreSQL and real Redis.

The Go caller owns namespace and team keys and registers all state through
the real HTTP routes. This process supplies sockets, storage and an
authoritative DNS zone. One JSON line announces readiness; stdin EOF, or a
stop signal, closes the services and drops only this fixture's database.

One stack can serve many tests in turn. Each line the caller writes to stdin
is a lease: a JSON object of the settings that belong to one test (LEASED),
which replaces the previous test's and is answered with a JSON line. A lease
carries its own domains, controllers and request receipts, and a full rate
limit allowance; an empty one, {}, ends the test's.
"""

import asyncio
import base64
from collections.abc import Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import sys
import tempfile
import time
from urllib.parse import quote
from uuid import uuid4

import asyncpg
import httpx
import dns.asyncresolver
from aweb.config import enforce_team_key_pins, require_registered_certificates
from aweb.testing import running_server
from aweb_naapp_testing.network import Certificates, DnsServer, make_certificates
from awid import registry as awid_registry
from awid.ratelimit import MemoryFixedWindowRateLimiter
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, running_registry
from awid.did import did_key_from_signing_key, generate_keypair
from awid.dns_verify import discover_registry_override
from awid.member_standing import FeedFollower, RegistryFeedReader
from awid.standing_clock import ClockEvidence, QualifiedClock
from awid_service.standing_feed import StandingSigner
from aweb.application_state import application_registry_client
from redis.asyncio import Redis
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from starlette.applications import Starlette
from starlette.routing import Mount, Route
import uvicorn


def record_requests(
    app: FastAPI, destination: Callable[[], Path | None], service: str
) -> None:
    """Record actual request outcomes, without credentials or request bodies,
    in the file destination names when each request is answered."""

    @app.middleware("http")
    async def record(request, call_next):
        response = await call_next(request)
        receipts = destination()
        if receipts is None:
            return response
        event = {
            "service": service,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
        }
        if service == "server":
            chain = request.headers.get("X-AWID-ID-Chain")
            if chain:
                event["id_chain_sha256"] = hashlib.sha256(chain.encode()).hexdigest()
            encoded = request.headers.get("X-AWEB-Signed-Payload")
            if encoded:
                payload = json.loads(
                    base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                )
                standing = payload.get("standing")
                if isinstance(standing, list):
                    event["standing_count"] = len(standing)
                    event["standing_sha256"] = hashlib.sha256(
                        json.dumps(
                            standing, sort_keys=True, separators=(",", ":")
                        ).encode()
                    ).hexdigest()
        with receipts.open("a") as output:
            output.write(json.dumps(event) + "\n")
        return response


async def lose_committed_body(body, reason):
    async for chunk in body:
        if chunk:
            raise ConnectionResetError(reason)
        yield chunk


def observe_post_run_status(app, role: str):
    """Observe fixture responses without emitting paths, subjects or bodies."""
    configured = os.environ.get("AW_COMMAND_POST_RUN_STATUS_DIAGNOSTIC")
    if not configured:
        return app
    destination = Path(configured)
    marker = destination.with_suffix(".phase")
    identity_requests = 0
    post_revocation_identity_requests = 0
    observed = 0

    async def observe(scope, receive, send):
        nonlocal identity_requests, observed, post_revocation_identity_requests
        if scope["type"] != "http":
            return await app(scope, receive, send)
        path, method = scope["path"], scope["method"]
        if method == "POST" and path == "/v1/id-certificates/status":
            lane = "identity_status"
            identity_requests += 1
        elif method == "GET" and re.fullmatch(
            r"/v1/namespaces/[^/]+/teams/[^/]+/certificates/[^/]+/status", path
        ):
            lane = "member_status"
        elif method == "PATCH" and re.fullmatch(r"/v1/namespaces/[^/]+", path):
            lane = "namespace_write"
        else:
            return await app(scope, receive, send)
        if not marker.is_file() or observed >= 64:
            return await app(scope, receive, send)
        phase = marker.read_text().strip()
        if phase not in {"before_approval", "after_revocation"}:
            return await app(scope, receive, send)
        observed += 1
        event = {
            "phase": phase,
            "role": role,
            "lane": lane,
            "http": 0,
            "complete": False,
            "shape": "not_examined",
        }
        if lane == "identity_status":
            event["request_number"] = identity_requests
            if phase == "after_revocation":
                post_revocation_identity_requests += 1
        owner_control = (
            lane == "identity_status"
            and phase == "after_revocation"
            and post_revocation_identity_requests == 2
        )
        incomplete_control = (
            owner_control and os.environ.get("AEGI3_POST_RUN_STATUS_INCOMPLETE") == "1"
        )
        row_control = (
            os.environ.get("AEGI3_POST_RUN_OWNER_ROW") if owner_control else None
        )
        incomplete_reply = b'{"identities":[]}'
        contents = bytearray()
        capture_limit = 256 * 1024
        deferred_start = None

        async def observe_send(message):
            nonlocal deferred_start
            if message["type"] == "http.response.start":
                event["http"] = message["status"]
                for name, value in message.get("headers", ()):
                    if name == b"retry-after" and len(value) <= 3 and value.isdigit():
                        event["retry_after_seconds"] = int(value)
                if incomplete_control and event["http"] == 200:
                    event["incomplete_control"] = True
                    message = {
                        **message,
                        "headers": [
                            (name, value)
                            for name, value in message.get("headers", ())
                            if name not in (b"content-length", b"content-encoding")
                        ]
                        + [(b"content-length", str(len(incomplete_reply)).encode())],
                    }
                elif row_control in {"omitted", "missing"} and event["http"] == 200:
                    deferred_start = message
                    return
            elif message["type"] == "http.response.body":
                if deferred_start is not None:
                    chunk = message.get("body", b"")
                    if len(contents) + len(chunk) > capture_limit:
                        raise ValueError(
                            "disposable owner status exceeded the diagnostic bound"
                        )
                    contents.extend(chunk)
                    if message.get("more_body", False):
                        return
                    payload = json.loads(contents)
                    if len(payload["identities"]) != 1 or payload["missing"] != []:
                        raise ValueError(
                            "disposable owner status did not contain its exact row"
                        )
                    row = payload["identities"].pop()
                    if row_control == "missing":
                        payload["missing"] = [row["id"]]
                    reply = json.dumps(payload, separators=(",", ":")).encode()
                    event["owner_row_control"] = row_control
                    event["missing_rows"] = len(payload["missing"])
                    headers = [
                        (name, value)
                        for name, value in deferred_start.get("headers", ())
                        if name not in (b"content-length", b"content-encoding")
                    ]
                    headers.append((b"content-length", str(len(reply)).encode()))
                    await send({**deferred_start, "headers": headers})
                    contents.clear()
                    message = {**message, "body": reply}
                if event.get("incomplete_control"):
                    if message.get("more_body", False):
                        return
                    message = {**message, "body": incomplete_reply}
                if lane == "identity_status" and 200 <= event["http"] < 300:
                    chunk = message.get("body", b"")
                    if len(contents) + len(chunk) <= capture_limit:
                        contents.extend(chunk)
                    else:
                        event["shape"] = "over_diagnostic_limit"
                if not message.get("more_body", False):
                    event["complete"] = True
            await send(message)

        try:
            await app(scope, receive, observe_send)
        finally:
            if (
                contents
                and event["complete"]
                and event["shape"] != "over_diagnostic_limit"
            ):
                try:
                    payload = json.loads(contents)
                except (ValueError, UnicodeError, RecursionError):
                    event["shape"] = "invalid_json"
                else:
                    rows = (
                        payload.get("identities") if isinstance(payload, dict) else None
                    )
                    if not isinstance(payload, dict):
                        event["shape"] = "non_object"
                    elif not isinstance(rows, list):
                        event["shape"] = "no_identity_rows"
                    elif not all(
                        isinstance(row, dict) and isinstance(row.get("id"), str)
                        for row in rows
                    ):
                        event["shape"] = "invalid_identity_row"
                    else:
                        event["shape"] = "identity_rows"
                        event["rows"] = min(len(rows), 64)
            with destination.open("a") as output:
                output.write(json.dumps(event, separators=(",", ":")) + "\n")

    return observe


def fail_after_certificate_registration(
    app: FastAPI, domain: str, destination: Path, *, lose_response: bool
) -> None:
    registration = f"/v1/namespaces/{domain}/teams/backend/certificates"
    signing_key = destination.parent.parent / "signing.key"
    armed = True

    @app.middleware("http")
    async def obstruct_after_registration(request, call_next):
        nonlocal armed
        response = await call_next(request)
        # The recipient key exists by registration; the issuer is registered
        # earlier. The successful response establishes the committed write.
        if (
            armed
            and request.method == "POST"
            and request.url.path == registration
            and 200 <= response.status_code < 300
            and signing_key.is_file()
        ):
            armed = False
            if lose_response:
                response.body_iterator = lose_committed_body(
                    response.body_iterator,
                    "fixture dropped committed certificate response",
                )
            else:
                destination.mkdir(mode=0o700, parents=True)
        return response


def lose_first_grant_revoke_response(app: FastAPI) -> None:
    """The first successful grant revoke commits; its reply is then dropped."""
    armed = True

    @app.middleware("http")
    async def drop_after_revoke(request, call_next):
        nonlocal armed
        response = await call_next(request)
        if (
            armed
            and request.method == "POST"
            and request.url.path.startswith("/v1/identity-grants/")
            and request.url.path.endswith("/revoke")
            and 200 <= response.status_code < 300
        ):
            armed = False
            response.body_iterator = lose_committed_body(
                response.body_iterator,
                "fixture dropped committed grant revoke response",
            )
        return response


def refuse_first_id_certificate_registration(app: FastAPI) -> None:
    """The first ID certificate registration is refused before the registry
    sees it: a subject's import stops after its did:aw is registered and
    before its certificate is."""
    armed = True

    @app.middleware("http")
    async def refuse_first_registration(request, call_next):
        nonlocal armed
        if (
            armed
            and request.method == "POST"
            and request.url.path == "/v1/id-certificates/register"
        ):
            armed = False
            return JSONResponse(
                {"detail": "fixture refused the first ID certificate registration"},
                status_code=503,
            )
        return await call_next(request)


def write_zone_files(directory: Path, answers) -> None:
    """Write each domain's records as <directory>/<domain>.zone.

    The same records the zone answers, in the zone-file form CoreDNS's file
    plugin serves (as scripts/e2e/user_paths_stack.py's test.zone), for a
    resolver that cannot be pointed at the zone's ephemeral port
    (AW_COMMAND_DNS_ZONE_DIR). Each write replaces the file whole and raises
    its serial above the previous file's, so a reloading server takes it.
    """
    domains: dict[str, list[str]] = {}
    for (name, kind), values in answers.items():
        domain = name.split(".", 1)[1]
        domains.setdefault(domain, []).extend(
            f"{name}. 1 IN {kind} {value}\n" for value in values
        )
    for domain, records in domains.items():
        path = directory / f"{domain}.zone"
        serial = 1
        if path.exists():
            serial = int(re.search(r"\((\d+) ", path.read_text())[1]) + 1
        staged = path.with_name(path.name + ".tmp")
        staged.write_text(
            f"$ORIGIN {domain}.\n$TTL 1\n"
            f"@ IN SOA ns.{domain}. hostmaster.{domain}. ({serial} 1 1 1 1)\n"
            f"@ IN NS ns.{domain}.\nns IN A 127.0.0.1\n" + "".join(records)
        )
        os.replace(staged, path)


# The settings a lease carries. Every other setting belongs to the stack.
LEASED = {
    "AW_COMMAND_DOMAIN",
    "AW_COMMAND_CONTROLLER",
    "AW_COMMAND_DNS_REGISTRY",
    "AW_COMMAND_DNS_RECORD_FILE",
    "AW_COMMAND_TEAM_REGISTRY_DOMAIN",
    "AW_COMMAND_TEAM_REGISTRY_CONTROLLER",
    "AW_COMMAND_HTTP_RECEIPTS",
}


def awid_answers(
    settings: Mapping[str, str], team_registry_url: str, peer_registry_url: str = ""
) -> dict:
    """The zone's _awid records for the domains settings name.

    AW_COMMAND_DNS_RECORD_FILE, when set, is a test's file holding the _awid
    value it published, as an operator publishes DNS once the controller is
    prepared: each query is answered with the file's current value, and with
    no record while the file is absent or empty. Otherwise the record is
    fixed: AW_COMMAND_CONTROLLER, and AW_COMMAND_DNS_REGISTRY, when set, as
    its explicit registry field; unset, the record names none.
    """
    if record_file := settings.get("AW_COMMAND_DNS_RECORD_FILE"):

        def published(_queries: int) -> list[str]:
            try:
                value = Path(record_file).read_text().strip()
            except FileNotFoundError:
                return []
            return [f'"{value}"'] if value else []

        answer = published
    else:
        record = f"awid=v1; controller={settings['AW_COMMAND_CONTROLLER']};"
        if dns_registry := peer_registry_url or settings.get("AW_COMMAND_DNS_REGISTRY"):
            record += f" registry={dns_registry};"
        answer = [f'"{record}"']
    answers = {("_awid." + settings["AW_COMMAND_DOMAIN"], "TXT"): answer}
    if peer_domain := settings.get("AW_COMMAND_PEER_DOMAIN"):
        peer_controller = settings["AW_COMMAND_PEER_CONTROLLER"]
        answers[("_awid." + peer_domain, "TXT")] = [
            f'"awid=v1; controller={peer_controller}; registry={peer_registry_url};"'
        ]
        answers[(TEAM_REGISTRY_HOST, "A")] = ["127.0.0.1"]
        answers[("localhost", "A")] = ["127.0.0.1"]
    if team_domain := settings.get("AW_COMMAND_TEAM_REGISTRY_DOMAIN"):
        team_controller = settings["AW_COMMAND_TEAM_REGISTRY_CONTROLLER"]
        answers[("_awid." + team_domain, "TXT")] = [
            f'"awid=v1; controller={team_controller}; registry={team_registry_url};"'
        ]
    return answers


class FixtureHostResolver:
    """Resolve federation endpoints through the fixture's authoritative zone."""

    def __init__(self, resolver: dns.asyncresolver.Resolver) -> None:
        self.resolver = resolver

    async def resolve_all(self, hostname: str) -> tuple[str, ...]:
        records = await self.resolver.resolve(hostname, "A", search=False)
        return tuple(record.address for record in records)


# The second registry's host name (AW_COMMAND_TEAM_REGISTRY_DOMAIN), which
# listens on loopback.
TEAM_REGISTRY_HOST = "team-registry.test"


class OriginTransport(httpx.AsyncBaseTransport):
    """Deliver each registry request to the registry app serving its origin."""

    def __init__(self, by_origin: dict[str, httpx.AsyncBaseTransport]) -> None:
        self.by_origin = {
            origin.rstrip("/"): transport for origin, transport in by_origin.items()
        }

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        origin = f"{request.url.scheme}://{request.url.netloc.decode()}"
        transport = self.by_origin.get(origin)
        if transport is None:
            raise httpx.ConnectError(
                f"no fixture registry at {origin}", request=request
            )
        return await transport.handle_async_request(request)


def bind_loopback_listener() -> tuple[socket.socket, str]:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    return sock, f"http://127.0.0.1:{sock.getsockname()[1]}"


async def serve_fixture_app(
    app, *, sock: socket.socket, resources: AsyncExitStack, certificates=None
) -> None:
    tls = (
        {
            "ssl_certfile": str(certificates.cert_file),
            "ssl_keyfile": str(certificates.key_file),
        }
        if certificates
        else {}
    )
    server = uvicorn.Server(
        uvicorn.Config(app, lifespan="off", log_level="warning", ws="none", **tls)
    )
    task = asyncio.create_task(server.serve(sockets=[sock]))

    async def stop():
        server.should_exit = True
        await asyncio.wait_for(task, timeout=10)

    resources.push_async_callback(stop)
    async with asyncio.timeout(30):
        while not server.started:
            if task.done():
                await task
                raise RuntimeError("fixture service exited before listening")
            await asyncio.sleep(0.01)


@asynccontextmanager
async def administrator(connect):
    """A connection for one statement: the fixture may outlive PostgreSQL's
    idle_session_timeout."""
    admin = await connect()
    try:
        yield admin
    finally:
        await admin.close()


async def create_owned_database(connect, name: str, resources: AsyncExitStack) -> None:
    """Create a database this process owns, with its drop registered first.

    A CREATE that commits without its answer reaching this process is still
    dropped; the drop names only this database and tolerates its absence.
    """

    async def drop() -> None:
        async with administrator(connect) as admin:
            await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')

    resources.push_async_callback(drop)
    async with administrator(connect) as admin:
        await admin.execute(f'CREATE DATABASE "{name}"')


async def main(stop: asyncio.Event) -> None:
    # A live record file's answers change as its test publishes, and zone
    # files hold the records written at start, so the two are refused
    # together before any service is touched.
    record_file = os.environ.get("AW_COMMAND_DNS_RECORD_FILE", "")
    zone_directory = os.environ.get("AW_COMMAND_DNS_ZONE_DIR", "")
    if record_file and zone_directory:
        raise SystemExit(
            "AW_COMMAND_DNS_RECORD_FILE and AW_COMMAND_DNS_ZONE_DIR cannot be set together: "
            "zone files are written once at start and cannot follow a live record file"
        )
    # The isolated runner owns these services. Never fall back to a host DB.
    host, redis_url = os.environ["PGHOST"], os.environ["REDIS_URL"]
    database = "aw_command_" + uuid4().hex
    user, password = (
        os.environ.get("PGUSER", "postgres"),
        os.environ.get("PGPASSWORD", "postgres"),
    )
    port = int(os.environ.get("PGPORT", "5432"))
    async with AsyncExitStack() as resources:
        admin = partial(
            asyncpg.connect,
            host=host,
            port=port,
            user=user,
            password=password,
            database=os.environ.get("PGDATABASE", "postgres"),
        )
        await create_owned_database(admin, database, resources)
        dsn = f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{database}"
        standing = os.environ.get("AW_COMMAND_STANDING") == "true"
        certificates = None
        if standing:
            if selected_tls := os.environ.get("AW_COMMAND_TLS_DIR"):
                directory = Path(selected_tls)
                certificates = Certificates(
                    directory / "ca.pem",
                    directory / "server.pem",
                    directory / "server.key",
                )
                if not certificates.ca_file.exists():
                    certificates = make_certificates(
                        directory, ["localhost", TEAM_REGISTRY_HOST], []
                    )
            else:
                directory = Path(
                    resources.enter_context(
                        tempfile.TemporaryDirectory(prefix="aweb-standing-tls-")
                    )
                )
                certificates = make_certificates(
                    directory, ["localhost", TEAM_REGISTRY_HOST], []
                )
        registry_sock, registry_url = bind_loopback_listener()
        resources.callback(registry_sock.close)
        if standing:
            registry_url = registry_url.replace("http://127.0.0.1", "https://localhost")
        peer_registry_url = ""
        if os.environ.get("AW_COMMAND_PEER_DOMAIN"):
            registry_url = registry_url.replace("localhost", TEAM_REGISTRY_HOST)
            peer_registry_url = registry_url
        # AW_COMMAND_TEAM_REGISTRY_DOMAIN, with standing, serves that domain
        # from a second real registry, with its own database, issuer origin,
        # signer and feed, and _awid record naming it; identities stay at the
        # first. The server follows both feeds (docs/team-auth-envelope-v2.md,
        # "Ordinary member standing", cross-issuer).
        team_domain = os.environ.get("AW_COMMAND_TEAM_REGISTRY_DOMAIN", "")
        if team_domain and not standing:
            raise RuntimeError("A second team registry needs AW_COMMAND_STANDING=true")
        team_registry_url = ""
        team_database = ""
        if team_domain:
            team_database = "aw_command_" + uuid4().hex
            await create_owned_database(admin, team_database, resources)
            team_dsn = f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{team_database}"
            team_registry_sock, team_registry_url = bind_loopback_listener()
            resources.callback(team_registry_sock.close)
            # A registry's _awid record may not name localhost
            # (awid.dns_verify), so the second registry has a test host name
            # its certificate covers. The server reaches it by origin through
            # OriginTransport; a client dials the name to loopback.
            team_registry_url = team_registry_url.replace(
                "http://127.0.0.1", f"https://{TEAM_REGISTRY_HOST}"
            )
        if peer_registry_url and os.environ.get("AW_COMMAND_SERVER_REGISTRY") == "team":
            # Both mounted services trust the founding's DNS-named registry
            # for private team reads. The peer is a distinct namespace there.
            peer_registry_url = team_registry_url
        server_sock, server_url = bind_loopback_listener()
        resources.callback(server_sock.close)
        server_listener_origin = server_url
        # AW_COMMAND_SERVER_HOST names the server's loopback host (localhost,
        # which a team server record may name in development, where a literal
        # IP is refused), and AW_COMMAND_SERVER_MOUNT serves its API under a
        # mount, such as /api. Unset, the server is at its bare loopback origin.
        server_origin = server_url
        if server_host := os.environ.get("AW_COMMAND_SERVER_HOST"):
            server_origin = server_url.replace("127.0.0.1", server_host, 1)
        if public_origin := os.environ.get("AW_COMMAND_SERVER_PUBLIC_ORIGIN"):
            server_origin = public_origin
        server_mount = os.environ.get("AW_COMMAND_SERVER_MOUNT", "")
        server_url = server_origin + server_mount
        peer_origin = ""
        if os.environ.get("AW_COMMAND_PEER_SERVICE") == "true":
            if not peer_registry_url or certificates is None:
                raise ValueError(
                    "The peer service requires a peer namespace and TLS registry"
                )
            peer_sock, peer_listener = bind_loopback_listener()
            resources.callback(peer_sock.close)
            peer_origin = peer_listener.replace("127.0.0.1", "localhost", 1)
            peer_database = "aw_command_" + uuid4().hex
            await create_owned_database(admin, peer_database, resources)
            peer_dsn = dsn.rsplit("/", 1)[0] + "/" + peer_database
        domain = os.environ["AW_COMMAND_DOMAIN"]
        # Real DNS packets pass through the production domain verifier.
        answers = awid_answers(os.environ, team_registry_url, peer_registry_url)
        zone = DnsServer(answers)
        await zone.start()
        resources.callback(zone.close)
        if zone_directory:
            write_zone_files(Path(zone_directory), answers)
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers, resolver.port = ["127.0.0.1"], zone.port
        dns.asyncresolver.default_resolver = resolver
        # AW_COMMAND_SERVER_REGISTRY=team makes the second, DNS-named registry
        # the server's home registry, the one its service token reaches: the
        # shared-registry world, where an organisation founded at that
        # registry (an _awid record names no loopback origin) and its server
        # share one registry.
        server_registry = registry_url if standing else REGISTRY_URL
        if os.environ.get("AW_COMMAND_SERVER_REGISTRY") == "team":
            if not team_registry_url:
                raise RuntimeError(
                    "AW_COMMAND_SERVER_REGISTRY=team needs AW_COMMAND_TEAM_REGISTRY_DOMAIN"
                )
            server_registry = team_registry_url
        os.environ.update(
            APP_ENV="development",
            AWEB_DATABASE_URL=dsn,
            AWID_DATABASE_URL=dsn,
            AWID_SERVICE_TOKEN=SERVICE_TOKEN,
            AWID_REGISTRY_URL=server_registry,
            AWID_PUBLIC_REGISTRY_URL=registry_url,
            AWEB_PUBLIC_ORIGIN=server_origin,
            AWEB_DISCOVERY_ORIGIN=server_origin,
            AWEB_REDIS_URL=redis_url,
            AWEB_REQUIRE_REGISTERED_CERTIFICATES="true",
            AWEB_ENFORCE_TEAM_KEY_PINS="true",
        )
        os.environ.pop("AWID_SKIP_DNS_VERIFY", None)
        os.environ.pop("AWID_RATE_LIMIT_DISABLED", None)
        if peer_origin:
            # Each listener must check the origin at which it received the act.
            os.environ.pop("AWEB_DISCOVERY_ORIGIN", None)
        if not require_registered_certificates() or not enforce_team_key_pins():
            raise RuntimeError(
                "Enable registered certificates and team-key pins before publishing fixture readiness"
            )
        redis = await resources.enter_async_context(
            Redis.from_url(redis_url, decode_responses=True)
        )
        registry = await resources.enter_async_context(
            running_registry(dsn, redis=redis)
        )
        registry.app.state.rate_limiter = MemoryFixedWindowRateLimiter()
        registry.app.state.awid_public_origins = (REGISTRY_URL, registry_url)
        if standing:
            # The fixture owns its loopback issuer and signing key. Use the
            # real issuer and feed code; no synthetic statement or deny state.
            seed, verify_key = generate_keypair()
            registry.app.state.standing_signer = StandingSigner(
                registry_url, seed, did_key_from_signing_key(seed)
            )
        receipts = os.environ.get("AW_COMMAND_HTTP_RECEIPTS", "")
        recorded = bool(receipts)

        def receipts_file() -> Path | None:
            return Path(receipts) if receipts else None

        if recorded:
            record_requests(registry.app, receipts_file, "registry")
        if destination := os.environ.get("AW_COMMAND_CERTIFICATE_DESTINATION"):
            fail_after_certificate_registration(
                registry.app,
                domain,
                Path(destination),
                lose_response=os.environ.get("AW_COMMAND_CERTIFICATE_RESPONSE_LOSS")
                == "true",
            )
        if os.environ.get("AW_COMMAND_ID_CERTIFICATE_REFUSAL") == "true":
            refuse_first_id_certificate_registration(registry.app)
        registry_apps = [registry.app]
        await serve_fixture_app(
            observe_post_run_status(registry.app, "primary"),
            sock=registry_sock,
            resources=resources,
            certificates=certificates,
        )
        awid_transport = registry.transport
        domain_registry = None
        if team_domain:
            team_registry = await resources.enter_async_context(
                running_registry(team_dsn, redis=redis)
            )
            team_registry.app.state.rate_limiter = MemoryFixedWindowRateLimiter()
            team_registry.app.state.awid_public_origins = (team_registry_url,)
            team_seed, team_verify_key = generate_keypair()
            team_registry.app.state.standing_signer = StandingSigner(
                team_registry_url, team_seed, did_key_from_signing_key(team_seed)
            )
            if recorded:
                record_requests(team_registry.app, receipts_file, "team_registry")
            registry_apps.append(team_registry.app)
            await serve_fixture_app(
                observe_post_run_status(team_registry.app, "named"),
                sock=team_registry_sock,
                resources=resources,
                certificates=certificates,
            )

            # Production selects each domain's registry from its _awid record
            # (awid.registry.RegistryClient._registry_url_for_domain), which
            # an injected transport turns off. The same discovery, against
            # this zone, selects the second registry for the team domain.
            async def domain_registry(domain: str) -> str:
                return await discover_registry_override(domain) or registry_url

            awid_transport = OriginTransport(
                {
                    REGISTRY_URL: registry.transport,
                    registry_url: registry.transport,
                    team_registry_url: team_registry.transport,
                }
            )
        server = await resources.enter_async_context(
            running_server(
                dsn,
                redis,
                awid_transport=awid_transport,
                domain_registry_resolver=domain_registry,
                public_origin=server_origin,
            )
        )
        peer = None
        if peer_origin:
            peer_redis = await resources.enter_async_context(
                Redis.from_url(
                    redis_url.rsplit("/", 1)[0] + "/1", decode_responses=True
                )
            )
            peer = await resources.enter_async_context(
                running_server(
                    peer_dsn,
                    peer_redis,
                    awid_transport=awid_transport,
                    domain_registry_resolver=domain_registry,
                    public_origin=peer_origin,
                )
            )
        if peer_registry_url:
            # The servers discover and verify federation authority over the
            # fixture's real DNS and TLS endpoints.
            host_resolver = FixtureHostResolver(resolver)
            trust = ssl.create_default_context(cafile=str(certificates.ca_file))
            for listening_server in (server,) if peer is None else (server, peer):
                federation = listening_server.app.state.federation_authority.resolver
                federation.host_resolver = host_resolver
                federation.ssl_context = trust
        if standing:
            # The test supplies its own time owner: the host's wall clock, read
            # together with the elapsed clock. Production reads the Linux
            # kernel's (awid.standing_clock), which macOS does not have and a
            # test host need not have synchronised. The
            # production clock's interval, ceiling and fault checks remain
            # real.
            def host_clock_evidence() -> ClockEvidence:
                return ClockEvidence(
                    utc_at_acquisition=time.time(),
                    error_bound=0.05,
                    acquired_at=time.monotonic(),
                    drift_bound=0.0001,
                    provenance="fixture host clock",
                )

            clock = QualifiedClock(
                elapsed=time.monotonic, evidence=host_clock_evidence, ceiling=0.5
            )
            feeds = server.app.state.standing_feeds
            feeds.clock = clock
            reader = RegistryFeedReader(
                application_registry_client(server.app.state), registry_url
            )
            follower = FeedFollower(
                issuer=registry_url,
                reader=reader,
                clock=clock,
                pinned_key=verify_key,
            )
            # A verified complete head can initialize a cold floor. Read it
            # from the real registry before publishing fixture readiness.
            follower.view.apply(await reader.read_range(0), now=clock())
            feeds.add(follower)
            feed_tasks = [asyncio.create_task(follower.run(poll_interval=1.0))]
            if peer is not None:
                peer_feeds = peer.app.state.standing_feeds
                peer_feeds.clock = clock
                peer_reader = RegistryFeedReader(
                    application_registry_client(peer.app.state), registry_url
                )
                peer_follower = FeedFollower(
                    issuer=registry_url,
                    reader=peer_reader,
                    clock=clock,
                    pinned_key=verify_key,
                )
                peer_follower.view.apply(await peer_reader.read_range(0), now=clock())
                peer_feeds.add(peer_follower)
                feed_tasks.append(
                    asyncio.create_task(peer_follower.run(poll_interval=1.0))
                )
            # AW_COMMAND_UNMET_TEAM_REGISTRY leaves the second registry's feed
            # for the server to start following at the first request that
            # needs it.
            if (
                team_domain
                and os.environ.get("AW_COMMAND_UNMET_TEAM_REGISTRY") != "true"
            ):
                for listener in (server,) if peer is None else (server, peer):
                    team_reader = RegistryFeedReader(
                        application_registry_client(listener.app.state),
                        team_registry_url,
                    )
                    team_follower = FeedFollower(
                        issuer=team_registry_url,
                        reader=team_reader,
                        clock=clock,
                        pinned_key=team_verify_key,
                    )
                    team_follower.view.apply(
                        await team_reader.read_range(0), now=clock()
                    )
                    listener.app.state.standing_feeds.add(team_follower)
                    feed_tasks.append(
                        asyncio.create_task(team_follower.run(poll_interval=1.0))
                    )

            async def stop_feed():
                for task in feed_tasks:
                    task.cancel()
                await asyncio.gather(*feed_tasks, return_exceptions=True)

            resources.push_async_callback(stop_feed)
        if recorded:
            record_requests(server.app, receipts_file, "server")
        if os.environ.get("AW_COMMAND_GRANT_REVOKE_RESPONSE_LOSS") == "true":
            lose_first_grant_revoke_response(server.app)
        served = server.app
        if server_mount:
            # The API at the mount, as a proxy serving it at a prefix does:
            # requests to <mount>/... reach the app with root_path set.
            routes = [Mount(server_mount, app=server.app)]
            if peer is not None:
                # The published delivery origin serves federation at its
                # root; preserve the signed path at the same native handler.
                routes.append(
                    Route("/v1/federation/messages", server.app, methods=["POST"])
                )
            served = Starlette(routes=routes)
        await serve_fixture_app(served, sock=server_sock, resources=resources)
        if peer is not None:
            if recorded:
                record_requests(peer.app, receipts_file, "peer_server")
            await serve_fixture_app(peer.app, sock=peer_sock, resources=resources)
        print(
            json.dumps(
                {
                    "registry_url": registry_url,
                    "team_registry_url": team_registry_url,
                    "server_url": server_url,
                    "server_listener_url": server_listener_origin + server_mount,
                    "peer_server_url": peer_origin,
                    # The authoritative zone, for clients that resolve the
                    # domain's _awid record themselves.
                    "dns_port": zone.port,
                    "registry_ca_file": str(certificates.ca_file)
                    if certificates
                    else "",
                    # The longest a revocation may take to reach this server:
                    # one fresh window of the cached revocation list plus its
                    # stale-while-revalidate window.
                    "revocation_window_seconds": awid_registry._TEAM_REVOCATIONS_CACHE_TTL_SECONDS
                    * awid_registry._STALE_MULTIPLIER,
                    # The databases this process created and drops when it
                    # stops; the second only with a second team registry.
                    "database": database,
                    "team_database": team_database,
                }
            ),
            flush=True,
        )

        def lease(line: bytes) -> None:
            nonlocal receipts
            settings = json.loads(line)
            if unknown := settings.keys() - LEASED:
                raise RuntimeError(f"A lease cannot set {sorted(unknown)}")
            if settings.get("AW_COMMAND_TEAM_REGISTRY_DOMAIN") and not team_domain:
                raise RuntimeError("This stack has no second registry to lease")
            if settings.get("AW_COMMAND_HTTP_RECEIPTS") and not recorded:
                raise RuntimeError("This stack records no receipts to lease")
            zone.records = awid_answers(settings, team_registry_url) if settings else {}
            receipts = settings.get("AW_COMMAND_HTTP_RECEIPTS", "")
            for app in registry_apps:
                app.state.rate_limiter = MemoryFixedWindowRateLimiter()
            print(
                json.dumps({"leased": settings.get("AW_COMMAND_DOMAIN", "")}),
                flush=True,
            )

        await until_input_closes_or(stop, lease)


async def until_input_closes_or(
    stop: asyncio.Event, lease: Callable[[bytes], None]
) -> None:
    """Give each stdin line to lease, and return at stdin EOF or once stop is
    set, reading stdin without a thread that shutdown would wait on."""
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    transport, _ = await loop.connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
    )

    async def take_leases() -> None:
        while line := await reader.readline():
            lease(line)

    waits = {asyncio.create_task(take_leases()), asyncio.create_task(stop.wait())}
    try:
        done, _ = await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
        for wait in done:
            wait.result()
    finally:
        for wait in waits:
            wait.cancel()
        await asyncio.gather(*waits, return_exceptions=True)
        transport.close()


# A harness stopping its job (SIGTERM), a closed terminal (SIGHUP) and Ctrl-C
# (SIGINT) signal the whole process group, and uv forwards each one again.
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)


async def run_until_stopped() -> None:
    """Run main with every stop signal turned into a stop request.

    A signal never cancels main: it sets stop, which main reads once its
    services are up. Each owned acquisition therefore completes and is
    registered, and the exit stack unwinds in order and uninterrupted,
    whether it unwinds at EOF, on a failure or on a stop.
    """
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for stop_signal in STOP_SIGNALS:
        loop.add_signal_handler(stop_signal, stop.set)
    await main(stop)


if __name__ == "__main__":
    asyncio.run(run_until_stopped())
