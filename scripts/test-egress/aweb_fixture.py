#!/usr/bin/env python3
"""Real aweb/AWID command-test stack on disposable PostgreSQL and real Redis.

The Go caller owns namespace and team keys and registers all state through
the real HTTP routes. This process supplies sockets, storage and an
authoritative DNS zone. One JSON line announces readiness; stdin EOF closes
the services and drops only this fixture's database.
"""

import asyncio
import base64
from contextlib import AsyncExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from urllib.parse import quote
from uuid import uuid4

import asyncpg
import dns.asyncresolver
from aweb.config import enforce_team_key_pins, require_registered_certificates
from aweb.testing import running_server
from aweb_naapp_testing.network import Certificates, DnsServer, make_certificates
from awid import registry as awid_registry
from awid.ratelimit import MemoryFixedWindowRateLimiter
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, running_registry
from awid.did import did_key_from_signing_key, generate_keypair
from awid.member_standing import FeedFollower, RegistryFeedReader
from awid.standing_clock import QualifiedClock
from awid_service.standing_feed import StandingSigner
from aweb.application_state import application_registry_client
from redis.asyncio import Redis
from fastapi import FastAPI
from starlette.applications import Starlette
from starlette.routing import Mount
import uvicorn


def record_requests(app: FastAPI, destination: Path, service: str) -> None:
    """Record actual request outcomes, without credentials or request bodies."""

    @app.middleware("http")
    async def record(request, call_next):
        response = await call_next(request)
        event = {
            "service": service,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
        }
        if service == "server":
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
        with destination.open("a") as output:
            output.write(json.dumps(event) + "\n")
        return response


async def lose_committed_body(body, reason):
    async for chunk in body:
        if chunk:
            raise ConnectionResetError(reason)
        yield chunk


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


async def main() -> None:
    # The isolated runner owns these services. Never fall back to a host DB.
    host, redis_url = os.environ["PGHOST"], os.environ["REDIS_URL"]
    database = "aw_command_" + uuid4().hex
    user, password = (
        os.environ.get("PGUSER", "postgres"),
        os.environ.get("PGPASSWORD", "postgres"),
    )
    port = int(os.environ.get("PGPORT", "5432"))
    async with AsyncExitStack() as resources:
        admin = await asyncpg.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=os.environ.get("PGDATABASE", "postgres"),
        )
        resources.push_async_callback(admin.close)
        await admin.execute(f'CREATE DATABASE "{database}"')
        resources.push_async_callback(
            admin.execute, f'DROP DATABASE "{database}" WITH (FORCE)'
        )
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
                    certificates = make_certificates(directory, ["localhost"], [])
            else:
                directory = Path(
                    resources.enter_context(
                        tempfile.TemporaryDirectory(prefix="aweb-standing-tls-")
                    )
                )
                certificates = make_certificates(directory, ["localhost"], [])
        registry_sock, registry_url = bind_loopback_listener()
        resources.callback(registry_sock.close)
        if standing:
            registry_url = registry_url.replace("http://127.0.0.1", "https://localhost")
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
        domain, controller = (
            os.environ["AW_COMMAND_DOMAIN"],
            os.environ["AW_COMMAND_CONTROLLER"],
        )
        # Real DNS packets pass through the production domain verifier.
        # AW_COMMAND_DNS_REGISTRY, when set, is published as the record's
        # explicit registry field; otherwise the record names none.
        record = f"awid=v1; controller={controller};"
        if dns_registry := os.environ.get("AW_COMMAND_DNS_REGISTRY"):
            record += f" registry={dns_registry};"
        zone = DnsServer({("_awid." + domain, "TXT"): [f'"{record}"']})
        await zone.start()
        resources.callback(zone.close)
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers, resolver.port = ["127.0.0.1"], zone.port
        dns.asyncresolver.default_resolver = resolver
        os.environ.update(
            APP_ENV="development",
            AWEB_DATABASE_URL=dsn,
            AWID_DATABASE_URL=dsn,
            AWID_SERVICE_TOKEN=SERVICE_TOKEN,
            AWID_REGISTRY_URL=registry_url if standing else REGISTRY_URL,
            AWID_PUBLIC_REGISTRY_URL=registry_url,
            AWEB_PUBLIC_ORIGIN=server_origin,
            AWEB_DISCOVERY_ORIGIN=server_origin,
            AWEB_REDIS_URL=redis_url,
            AWEB_REQUIRE_REGISTERED_CERTIFICATES="true",
            AWEB_ENFORCE_TEAM_KEY_PINS="true",
        )
        os.environ.pop("AWID_SKIP_DNS_VERIFY", None)
        os.environ.pop("AWID_RATE_LIMIT_DISABLED", None)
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
        if receipts := os.environ.get("AW_COMMAND_HTTP_RECEIPTS"):
            record_requests(registry.app, Path(receipts), "registry")
        if destination := os.environ.get("AW_COMMAND_CERTIFICATE_DESTINATION"):
            fail_after_certificate_registration(
                registry.app,
                domain,
                Path(destination),
                lose_response=os.environ.get("AW_COMMAND_CERTIFICATE_RESPONSE_LOSS")
                == "true",
            )
        await serve_fixture_app(
            registry.app,
            sock=registry_sock,
            resources=resources,
            certificates=certificates,
        )
        server = await resources.enter_async_context(
            running_server(
                dsn,
                redis,
                awid_transport=registry.transport,
                public_origin=server_origin,
            )
        )
        if standing:
            # A test supplies the qualification input on macOS, where the
            # Linux kernel NTP probe is unavailable. Wall/monotonic time and
            # the production clock's fault/step checks remain real.
            clock = QualifiedClock(synchronized=lambda: True)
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
            feed_task = asyncio.create_task(follower.run(poll_interval=1.0))

            async def stop_feed():
                feed_task.cancel()
                await asyncio.gather(feed_task, return_exceptions=True)

            resources.push_async_callback(stop_feed)
        if receipts:
            record_requests(server.app, Path(receipts), "server")
        if os.environ.get("AW_COMMAND_GRANT_REVOKE_RESPONSE_LOSS") == "true":
            lose_first_grant_revoke_response(server.app)
        served = server.app
        if server_mount:
            # The API at the mount, as a proxy serving it at a prefix does:
            # requests to <mount>/... reach the app with root_path set.
            served = Starlette(routes=[Mount(server_mount, app=server.app)])
        await serve_fixture_app(served, sock=server_sock, resources=resources)
        print(
            json.dumps(
                {
                    "registry_url": registry_url,
                    "server_url": server_url,
                    "server_listener_url": server_listener_origin + server_mount,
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
                }
            ),
            flush=True,
        )
        await asyncio.to_thread(sys.stdin.read)


if __name__ == "__main__":
    asyncio.run(main())
