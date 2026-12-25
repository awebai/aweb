"""Signed HTTP authentication uses the derived index of the complete real CRL."""

import json

import httpx
from request_signing import team_auth
import pytest

from aweb.answering_person import AnsweringPerson, resolve_answering_person
from awid import registry as registry_module
from awid.ratelimit import MemoryFixedWindowRateLimiter
from awid.registry import CachedRegistryClient, RegistryClient, RegistryError
from awid.team_certificate import decode_team_certificate
from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app as create_registry_app
from test_dashboard_privacy import TEAM, TEAM_NAME, registered_privacy_app  # noqa: F401
from test_messages_http import _encode_certificate, _make_certificate, _make_keypair

__all__ = ["registered_privacy_app"]


@pytest.mark.asyncio
@pytest.mark.parametrize("history,strict", [(0, False), (1000, True), (3000, False)])
async def test_warm_signed_auth_reads_no_full_crl_and_no_registry(
    registered_privacy_app, monkeypatch, history, strict
):  # noqa: F811
    env = registered_privacy_app
    monkeypatch.setenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", str(strict).lower())
    actor = env.actors["alice"]
    certificate_id = decode_team_certificate(actor.certificate)["certificate_id"]
    if history == 3000:
        # A ceiling that this history just meets, at 1000 entries a page.
        monkeypatch.setattr(registry_module, "MAX_REGISTRY_PAGES", 3)
    # Bulk-load historical revocations to exercise pagination at its ceiling.
    # The live certificate and its revocation use the registry and connect APIs.
    await env.registry_db.execute(
        """
        INSERT INTO {{tables.team_certificates}} (team_uuid, certificate_id, member_did_key, alias, revoked_at)
        SELECT t.team_uuid, 'old-' || n, $2, 'old-' || n, now()
        FROM {{tables.teams}} t CROSS JOIN generate_series(1, $3::int) n WHERE t.name = $1
    """,
        TEAM_NAME,
        actor.did,
        history,
    )
    requests, redis_reads = [], []

    class CountedTransport(httpx.ASGITransport):
        async def handle_async_request(self, request):
            requests.append((request.method, request.url.path))
            return await super().handle_async_request(request)

    class CountedRedis:
        def __getattr__(self, name):
            return getattr(env.redis, name)

        async def get(self, key):
            value = await env.redis.get(key)
            redis_reads.append(
                {
                    "command": "GET",
                    "full_crl": key == crl_key,
                    "generation": key.startswith("awid:cache_generation:"),
                    "bytes": len(value) if value is not None else 0,
                }
            )
            return value

        async def eval(self, script, count, *args):
            value = await env.redis.eval(script, count, *args)
            redis_reads.append(
                {
                    "command": "EVAL",
                    "full_crl": False,
                    "generation": False,
                    "bytes": sum(
                        len(item) for item in value if isinstance(item, (str, bytes))
                    )
                    if isinstance(value, list)
                    else 0,
                }
            )
            return value

    original = env.app.state.awid_registry_client
    cached = CachedRegistryClient(
        "http://registry.test",
        CountedRedis(),
        transport=CountedTransport(app=env.registry_app),
        service_token=original.service_token,
    )
    crl_key = cached._team_revocations_cache_key("example.test", TEAM_NAME)
    # Open the measured HTTP connection after cache population, independently
    # of the idle connection left by actor registration.
    async with httpx.AsyncClient(
        base_url=env.client.base_url, timeout=env.client.timeout
    ) as client:
        env.app.state.awid_registry_client = cached
        try:
            await cached.invalidate_team_certificate_cache("example.test", TEAM_NAME)
            # Populate using the real COMPLETE paginated registry read, outside
            # the HTTP client's deadline. No direct cache fixture substitutes it.
            assert (
                len(await cached.get_team_revocations("example.test", TEAM_NAME))
                == history
            )
            response = await client.get(
                "/v1/agents",
                auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
            )
            assert response.status_code == 200, response.text
            assert all(method == "GET" for method, _ in requests)
            requests.clear()
            redis_reads.clear()
            response = await client.get(
                "/v1/agents",
                auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
            )
            assert response.status_code == 200, response.text
            assert requests == []
            assert not any(row["full_crl"] for row in redis_reads)
            assert any(row["command"] == "EVAL" for row in redis_reads)
            print(
                "R8_CRL_HTTP_COST "
                + json.dumps(
                    {
                        "history": history,
                        "registration_required": strict,
                        "warm_http": len(requests),
                        "redis_commands": len(redis_reads),
                        "generation_gets": sum(
                            row["generation"] for row in redis_reads
                        ),
                        "returned_payload_bytes": sum(
                            row["bytes"] for row in redis_reads
                        ),
                    },
                    sort_keys=True,
                ),
                flush=True,
            )

            await cached.revoke_team_certificate(
                "example.test",
                TEAM_NAME,
                team_controller_signing_key=env.team_sk,
                certificate_id=certificate_id,
            )
            assert requests == [
                (
                    "POST",
                    f"/v1/namespaces/example.test/teams/{TEAM_NAME}/certificates/revoke",
                )
            ]
            crl_keys = (crl_key, crl_key + ":membership", crl_key + ":membership-meta")
            assert await env.redis.exists(*crl_keys) == 0
            if history == 3000:
                # One more revocation crosses the ceiling. A partial
                # list/index must never be installed, even with a service token.
                with pytest.raises(
                    RegistryError, match="pagination exceeded 3 pages"
                ) as error:
                    await cached.get_team_revocations("example.test", TEAM_NAME)
                assert error.value.status_code == 502
                assert await env.redis.exists(*crl_keys) == 0
            else:
                response = await client.get(
                    "/v1/agents",
                    auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate),
                )
                assert response.status_code == 401, response.text
                assert response.json()["detail"]["code"] == "certificate_revoked"
                assert certificate_id in await cached.get_team_revocations(
                    "example.test", TEAM_NAME
                )
        finally:
            env.app.state.awid_registry_client = original
            await cached.aclose()


async def _copy_registry(pool, source, target):
    """What a second copy of the registry's database holds that is one write
    behind: every row as it is now, taken without firing a trigger."""
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute("SET LOCAL session_replication_role = replica")
        tables = await conn.fetch(
            "SELECT table_name FROM information_schema.tables"
            " WHERE table_schema = $1 AND table_type = 'BASE TABLE'",
            target,
        )
        for (table,) in tables:
            clear = f'DELETE FROM "{target}"."{table}"'
            await conn.execute(clear)  # nonliteral-call: each table of the copy
            copy = (
                f'INSERT INTO "{target}"."{table}" SELECT * FROM "{source}"."{table}"'
            )
            await conn.execute(copy)  # nonliteral-call: each table of the copy


class _Switched(httpx.AsyncBaseTransport):
    """One registry address, answered by whichever database is in use."""

    def __init__(self, app):
        self.app = app

    async def handle_async_request(self, request):
        return await httpx.ASGITransport(app=self.app).handle_async_request(request)


@pytest.mark.asyncio
async def test_a_member_removed_after_the_registry_lost_a_write_is_refused(
    registered_privacy_app, shared_test_pool, monkeypatch
):  # noqa: F811
    """The registry goes on from a copy without its newest revocation, and the
    next one takes the same position (docs/awid-sot.md, revocations)."""
    env = registered_privacy_app
    clock = [1_000_000]
    monkeypatch.setattr(registry_module, "_cache_now", lambda: clock[0])
    copy_db = AwidDatabaseInfra(schema="privacy_registry_copy")
    await copy_db.initialize(shared_pool=shared_test_pool, run_migrations=True)
    copy = create_registry_app(
        db_infra=copy_db, redis=env.redis, rate_limiter=MemoryFixedWindowRateLimiter()
    )
    copy.state.awid_public_origins = ("http://registry.test",)

    original = env.app.state.awid_registry_client
    transport = _Switched(env.registry_app)
    cached = CachedRegistryClient(
        "http://registry.test",
        env.redis,
        transport=transport,
        service_token=original.service_token,
    )

    async def status(alias):
        """The server's answer to a member, past the age of a kept list."""
        clock[0] += 200
        actor = env.actors[alias]
        response = await env.client.get(
            "/v1/agents", auth=team_auth(actor.sk, actor.did, TEAM, actor.certificate)
        )
        return response.status_code

    async def remove(alias):
        # By another client: the server's own would drop its kept list.
        remover = RegistryClient(
            registry_url="http://registry.test", transport=transport
        )
        certificate = decode_team_certificate(env.actors[alias].certificate)
        try:
            await remover.revoke_team_certificate(
                "example.test",
                TEAM_NAME,
                team_controller_signing_key=env.team_sk,
                certificate_id=certificate["certificate_id"],
            )
        finally:
            await remover.aclose()

    async with copy.router.lifespan_context(copy):
        env.app.state.awid_registry_client = cached
        try:
            await cached.invalidate_team_certificate_cache("example.test", TEAM_NAME)
            await remove("carol")
            await _copy_registry(
                shared_test_pool, "privacy_registry", "privacy_registry_copy"
            )
            await remove("bob")
            assert await status("bob") == 401
            assert await status("alice") == 200
            transport.app = copy
            assert await status("bob") == 401, "the server knew this one"
            await remove("alice")
            assert await status("alice") == 401
        finally:
            env.app.state.awid_registry_client = original
            await cached.aclose()


@pytest.mark.asyncio
async def test_a_person_known_as_removed_admits_no_agent_after_a_lost_write(
    registered_privacy_app, shared_test_pool, monkeypatch
):  # noqa: F811
    """What a connect asks of the person that an agent answers to, when the
    registry has lost their removal and gives their certificate as active."""
    env = registered_privacy_app
    clock = [1_000_000]
    monkeypatch.setattr(registry_module, "_cache_now", lambda: clock[0])
    copy_db = AwidDatabaseInfra(schema="privacy_registry_copy")
    await copy_db.initialize(shared_pool=shared_test_pool, run_migrations=True)
    copy = create_registry_app(
        db_infra=copy_db, redis=env.redis, rate_limiter=MemoryFixedWindowRateLimiter()
    )
    copy.state.awid_public_origins = ("http://registry.test",)
    transport = _Switched(env.registry_app)
    token = env.app.state.awid_registry_client.service_token
    cached = CachedRegistryClient(
        "http://registry.test", env.redis, transport=transport, service_token=token
    )
    controller = RegistryClient(
        registry_url="http://registry.test", transport=transport, service_token=token
    )
    person_key, _, person_did = _make_keypair()
    person = (await controller.register_did(person_did, person_key)).did_aw

    async def admit(certificate_id, alias):
        certificate = _make_certificate(
            env.team_sk,
            env.team_did,
            person_did,
            team_id=TEAM,
            alias=alias,
            identity_scope="global",
            member_did_aw=person,
            certificate_id=certificate_id,
        )
        await controller.register_team_certificate(
            "example.test",
            TEAM_NAME,
            team_controller_signing_key=env.team_sk,
            certificate_id=certificate_id,
            member_did_key=person_did,
            member_did_aw=person,
            member_address=None,
            alias=alias,
            identity_scope="global",
            certificate=_encode_certificate(certificate),
        )

    async def answering():
        clock[0] += 200
        return await resolve_answering_person(cached, team_id=TEAM, did_aw=person)

    async with copy.router.lifespan_context(copy):
        try:
            await cached.invalidate_team_certificate_cache("example.test", TEAM_NAME)
            await admit("person-first", "person")
            assert await answering() == AnsweringPerson(person, "person-first")
            await _copy_registry(
                shared_test_pool, "privacy_registry", "privacy_registry_copy"
            )
            await controller.revoke_team_certificate(
                "example.test",
                TEAM_NAME,
                team_controller_signing_key=env.team_sk,
                certificate_id="person-first",
            )
            removed = AnsweringPerson(person, "person-first", revoked=True)
            assert await answering() == removed

            transport.app = copy
            assert await answering() == removed
            # The team removes them again at the registry, and admits them anew.
            await controller.revoke_team_certificate(
                "example.test",
                TEAM_NAME,
                team_controller_signing_key=env.team_sk,
                certificate_id="person-first",
            )
            await admit("person-second", "person")
            assert await answering() == AnsweringPerson(person, "person-second")
        finally:
            await cached.aclose()
            await controller.aclose()
