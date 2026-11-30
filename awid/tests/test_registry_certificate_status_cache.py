"""The exact certificate status cache, on the real registry and real Redis.

docs/awid-sot.md:114-117 and 955-972: one certificate's status, kept per
answering origin and certificate within its freshness, never a team list.
"""

import asyncio
import json
import os
import time
from contextlib import aclosing
from uuid import uuid4

import httpx
import pytest
from awid.registry import CachedRegistryClient, RegistryError
from redis.asyncio import Redis
from test_team_visibility_enforcement import _register_member, _revoke_member

DOMAIN, TEAM = "local", "base"


class _ObservedTransport(httpx.ASGITransport):
    """The real registry app, recording each path; it can delay or fail status reads."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.paths: list[str] = []
        self.status_delay = 0.0
        self.status_failures: list[httpx.Response] = []

    async def handle_async_request(self, request):
        path = request.url.path
        self.paths.append(path)
        if path.endswith("/status"):
            if self.status_delay:
                await asyncio.sleep(self.status_delay)
            if self.status_failures:
                return self.status_failures.pop(0)
        return await super().handle_async_request(request)

    def status_reads(self) -> int:
        return sum(path.endswith("/status") for path in self.paths)

    def list_reads(self) -> list[str]:
        return [
            path
            for path in self.paths
            if path.endswith("/certificates") or "revocation" in path
        ]


def _client(env, redis, *, origin=None):
    transport = _ObservedTransport(app=env.app, client=env.client._transport.client)
    origin = origin or f"http://{uuid4().hex}.registry.test"
    return CachedRegistryClient(origin, redis, transport=transport), transport


async def _member(env, alias="status-reader"):
    _, _, certificate_id = await _register_member(
        env.client, *env.team, DOMAIN, TEAM, alias
    )
    return certificate_id


@pytest.mark.asyncio
async def test_an_active_status_is_kept_within_its_freshness_then_read_again(
    controller_app,
):
    env = controller_app
    certificate_id = await _member(env)
    async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        sdk, transport = _client(env, redis)
        async with aclosing(sdk):
            first = await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            second = await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            assert first["status"] == second["status"] == "active"
            assert transport.status_reads() == 1

            await _revoke_member(env.client, *env.team, DOMAIN, TEAM, certificate_id)
            # Within its freshness the kept answer stands; past it, the next
            # read goes to the registry and sees the revocation.
            kept = await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            assert kept["status"] == "active"
            key = sdk._team_certificate_status_cache_key(
                f"{TEAM}:{DOMAIN}", certificate_id, registry_url=sdk.registry_url
            )
            entry = json.loads(await redis.get(key))
            assert entry["fresh_until"] - entry["fetched_at"] == 60
            entry["fresh_until"] = int(time.time()) - 1
            await redis.set(key, json.dumps(entry), ex=60)
            after = await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            assert after["status"] == "revoked"
            assert transport.status_reads() == 2
            assert transport.list_reads() == []


@pytest.mark.asyncio
async def test_a_genuine_absence_is_kept_only_briefly(controller_app):
    env = controller_app
    async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        sdk, transport = _client(env, redis)
        async with aclosing(sdk):
            unknown = str(uuid4())
            assert await sdk.get_team_certificate_status(DOMAIN, TEAM, unknown) is None
            assert await sdk.get_team_certificate_status(DOMAIN, TEAM, unknown) is None
            assert transport.status_reads() == 1
            await asyncio.sleep(2.1)
            assert await sdk.get_team_certificate_status(DOMAIN, TEAM, unknown) is None
            assert transport.status_reads() == 2
            assert transport.list_reads() == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        httpx.Response(503, json={"detail": "unavailable"}),
        httpx.Response(429, json={"detail": "throttled"}),
        httpx.Response(404, json={"detail": "Not Found"}),
        httpx.Response(200, json={"status": "active"}),
    ],
    ids=["error", "throttled", "not-the-exact-absence", "malformed"],
)
async def test_a_failed_or_malformed_read_is_unavailable_and_never_kept(
    controller_app, failure
):
    env = controller_app
    certificate_id = await _member(env)
    async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        sdk, transport = _client(env, redis)
        async with aclosing(sdk):
            transport.status_failures.append(failure)
            with pytest.raises(RegistryError):
                await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            # Nothing was kept: the next read asks the registry again.
            status = await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            assert status["status"] == "active"
            assert transport.status_reads() == 2


@pytest.mark.asyncio
async def test_origins_and_certificates_are_kept_apart_and_fresh_always_reads(
    controller_app,
):
    env = controller_app
    first_id, second_id = await _member(env, "first"), await _member(env, "second")
    async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        one, one_transport = _client(env, redis)
        other, other_transport = _client(env, redis)
        async with aclosing(one), aclosing(other):
            await one.get_team_certificate_status(DOMAIN, TEAM, first_id)
            await one.get_team_certificate_status(DOMAIN, TEAM, second_id)
            await other.get_team_certificate_status(DOMAIN, TEAM, first_id)
            assert one_transport.status_reads() == 2
            assert other_transport.status_reads() == 1
            await one.get_team_certificate_status_fresh(DOMAIN, TEAM, first_id)
            assert one_transport.status_reads() == 3
            assert one_transport.list_reads() == other_transport.list_reads() == []


@pytest.mark.asyncio
async def test_freshness_starts_before_the_read_not_when_it_returns(controller_app):
    env = controller_app
    certificate_id = await _member(env)
    async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        sdk, transport = _client(env, redis)
        async with aclosing(sdk):
            transport.status_delay = 2.5
            started = int(time.time())
            await sdk.get_team_certificate_status(DOMAIN, TEAM, certificate_id)
            key = sdk._team_certificate_status_cache_key(
                f"{TEAM}:{DOMAIN}", certificate_id, registry_url=sdk.registry_url
            )
            entry = json.loads(await redis.get(key))
            assert entry["fetched_at"] <= started + 1
