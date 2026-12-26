"""Isolated cache refresh tests with a simulated registry and a real Redis.

These explicit unadmitted-team fixtures exercise crypto verification, refresh
coalescing and cooldown behavior. They have no admitted native pin and cannot
prove key-change authority. Real admitted-pin/controller-act coverage lives in
test_team_key_pinning.py and test_admitted_team_key_cache.py.
"""

from __future__ import annotations

import asyncio
import os
from types import SimpleNamespace
from uuid import uuid4

import awid.registry as registry_module
import httpx
from request_signing import signed_request_headers
import pytest
import pytest_asyncio
from aweb.team_auth_deps import verify_request_certificate
from awid.registry import CachedRegistryClient
from awid.signing import sign_message
from fastapi import HTTPException
from redis.asyncio import Redis
from team_facts_fixtures import LegacyTeamFacts
from test_team_auth_deps import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _request_with_app_state,
)


class LegacyCacheRegistry(LegacyTeamFacts, CachedRegistryClient):
    """Real cache/transport, with independent explicit-legacy protection facts."""


@pytest_asyncio.fixture
async def world(monkeypatch, aweb_cloud_db):
    monkeypatch.delenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", raising=False)
    monkeypatch.setenv("AWEB_ENFORCE_TEAM_KEY_PINS", "false")
    domain = f"{uuid4().hex}.example"
    old, _, old_did = _make_keypair()
    new, _, new_did = _make_keypair()
    member, _, member_did = _make_keypair()
    env = SimpleNamespace(
        domain=domain,
        old=old,
        old_did=old_did,
        new=new,
        new_did=new_did,
        member=member,
        member_did=member_did,
        keys={"backend": old_did, "other": old_did},
        key_reads=0,
        revocation_reads=0,
        revoked=[],
        status=200,
        entered=asyncio.Event(),
        release=None,
        clients=[],
        # The real aweb schema holds the team-key pins verification reads.
        db_infra=SimpleNamespace(get_manager=lambda _name: aweb_cloud_db.aweb_db),
    )

    async def handler(request):
        if request.url.path.endswith("/certificates"):
            # OFF-mode registration measurement is distinct from controller
            # acquisition; its catalog request must not spend the key counter.
            return httpx.Response(200, json={"certificates": [], "has_more": False})
        if request.url.path.endswith("/revocations"):
            env.revocation_reads += 1
            return httpx.Response(
                200,
                json={
                    "revocations": [{"certificate_id": value} for value in env.revoked],
                    "has_more": False,
                },
            )
        name = request.url.path.rsplit("/", 1)[-1]
        env.key_reads += 1
        if name not in env.keys:
            return httpx.Response(404, json={"detail": "Team not found"})
        env.entered.set()
        if env.release is not None:
            await env.release.wait()
        return httpx.Response(
            env.status,
            json={
                "team_id": f"{name}:{domain}",
                "domain": domain,
                "name": name,
                "team_did_key": env.keys[name],
                "created_at": "2026-01-01T00:00:00Z",
            },
        )

    for name in env.keys:
        assert (
            await aweb_cloud_db.aweb_db.fetch_value(
                "SELECT count(*) FROM {{tables.teams}} WHERE team_id=$1",
                f"{name}:{domain}",
            )
            == 0
        )

    def client():
        value = LegacyCacheRegistry(
            registry_url="http://registry.test",
            redis_client=env.redis,
            transport=httpx.MockTransport(handler),
        )
        env.clients.append(value)
        return value

    env.client = client
    async with Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis:
        env.redis = redis
        try:
            env.registry = client()
            for name in env.keys:
                await env.registry.get_team_public_key(domain, name)
                await env.registry.get_team_revocations(domain, name)
            env.key_reads = env.revocation_reads = 0
            env.entered.clear()
            yield env
        finally:
            for value in env.clients:
                await value.aclose()
            async for key in redis.scan_iter(match=f"*{domain}*"):
                await redis.delete(key)


async def _elapse(env, seconds):
    """What Redis holds for the test's domain expires that much sooner."""
    async for key in env.redis.scan_iter(match=f"*{env.domain}*"):
        left = await env.redis.pttl(key)
        if left > 0:
            await env.redis.pexpire(key, max(0, left - seconds * 1000))


async def _verify(
    env,
    *,
    signer="new",
    name="backend",
    registry=None,
    cert_patch=None,
    headers_patch=None,
):
    cert = _make_certificate(
        getattr(env, signer),
        getattr(env, signer + "_did"),
        env.member_did,
        team_id=f"{name}:{env.domain}",
    )
    cert.update(cert_patch or {})
    headers = signed_request_headers(
        env.member,
        env.member_did,
        audience="https://local.example",
        path="/v1/tasks",
        team_id=cert["team_id"],
        certificate=_encode_certificate(cert),
    )
    headers.update(headers_patch or {})
    request = _request_with_app_state(headers)
    request.app.state.awid_registry_client = registry or env.registry
    return await verify_request_certificate(request, db=env.db_infra)


async def _refused(env, **kwargs):
    with pytest.raises(HTTPException) as caught:
        await _verify(env, **kwargs)
    assert caught.value.status_code == 401
    return caught.value.detail


@pytest.mark.asyncio
async def test_unadmitted_registry_key_change_refreshes_verification_inputs(world):
    env = world
    # No admitted pin exists in this cache-only fixture. A simulated registry
    # response change exercises freshness, not controller rotation authority.
    env.keys["backend"] = env.new_did
    assert (await _verify(env, signer="old"))["verified_team_did_key"] == env.old_did
    assert env.key_reads == 0
    assert (await _verify(env))["verified_team_did_key"] == env.new_did
    assert env.key_reads == 1
    assert await env.registry.get_team_public_key(env.domain, "backend") == env.new_did
    assert (await _refused(env, signer="old"))["code"] == "team_key_not_current"
    assert env.key_reads == 1


@pytest.mark.asyncio
async def test_bad_certificate_flood_is_coalesced_including_slow_attempt(world):
    env = world
    env.release = asyncio.Event()
    # Count the callers that share the attempt: each joins it as soon as it
    # has read from Redis which registry to ask.
    refreshing, arrived = set(), []
    refresh = env.registry.refresh_team_key_after_signature_failure
    read_origin = env.registry._team_read_origin

    async def counted_refresh(*args, **kwargs):
        refreshing.add(asyncio.current_task())
        return await refresh(*args, **kwargs)

    async def counted_origin(*args, **kwargs):
        origin = await read_origin(*args, **kwargs)
        if asyncio.current_task() in refreshing:
            arrived.append(None)
        return origin

    env.registry.refresh_team_key_after_signature_failure = counted_refresh
    env.registry._team_read_origin = counted_origin
    calls = [asyncio.create_task(_refused(env)) for _ in range(16)]
    try:
        await asyncio.wait_for(env.entered.wait(), timeout=1)
        # The attempt lasts longer than its cooldown: waiters must still join
        # that attempt rather than starting their own requests.
        await _elapse(env, 6)
        more = [asyncio.create_task(_refused(env)) for _ in range(8)]
        calls.extend(more)
        async with asyncio.timeout(5):
            while len(arrived) < len(calls):
                await asyncio.sleep(0.01)
        assert env.key_reads == 1
    finally:
        env.release.set()
        await asyncio.gather(*calls)
    assert env.key_reads == 1


@pytest.mark.asyncio
async def test_cooldown_is_shared_by_clients_and_independent_per_team(world):
    env = world
    other_client = env.client()
    assert (await _refused(env))["code"] == "team_key_not_current"
    assert env.key_reads == 1
    assert (await _refused(env, registry=other_client))[
        "code"
    ] == "team_key_not_current"
    assert env.key_reads == 1
    await _refused(env, name="other", registry=other_client)
    assert env.key_reads == 2
    await _elapse(env, 5)
    await _refused(env, registry=other_client)
    assert env.key_reads == 3


@pytest.mark.asyncio
async def test_second_unadmitted_registry_key_change_refreshes_after_cooldown(world):
    env = world
    env.keys["backend"] = env.new_did
    await _verify(env)
    # Another external rotation within the window cannot force another read.
    env.keys["backend"] = env.old_did
    await _refused(env, signer="old")
    assert env.key_reads == 1
    await _elapse(env, 5)
    assert (await _verify(env, signer="old"))["verified_team_did_key"] == env.old_did
    assert env.key_reads == 2


@pytest.mark.asyncio
async def test_new_key_retry_reads_revocations_again(world):
    env = world
    env.keys["backend"] = env.new_did
    env.revoked = ["cert-001"]
    assert (await _refused(env))["code"] == "certificate_revoked"
    assert env.key_reads == 1
    assert env.revocation_reads == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 500, 404])
async def test_unchanged_or_failed_refresh_keeps_401_and_original_fact_age(
    world, status, monkeypatch
):
    env = world
    cache_key = env.registry._team_public_key_cache_key(env.domain, "backend")
    before = await env.redis.get(cache_key)
    # A read that renewed the age would write another second than the first.
    now = registry_module._cache_now
    monkeypatch.setattr(registry_module, "_cache_now", lambda: now() + 2)
    env.status = status
    assert (await _refused(env))["code"] == "team_key_not_current"
    assert env.key_reads == 1
    assert await env.redis.get(cache_key) == before
    await _refused(env)
    assert env.key_reads == 1


@pytest.mark.asyncio
async def test_member_mismatch_never_refreshes_team_key(world):
    _, _, wrong_member = _make_keypair()
    detail = await _refused(world, cert_patch={"member_did_key": wrong_member})
    assert detail == "member_key_mismatch"
    assert world.key_reads == 0


@pytest.mark.asyncio
async def test_redis_admission_failure_never_falls_back_to_an_unbounded_read(
    world, monkeypatch
):
    write = world.redis.set

    async def denied(*args, nx=False, **kwargs):
        if nx:
            raise OSError("Redis admission unavailable")
        return await write(*args, nx=nx, **kwargs)

    monkeypatch.setattr(world.redis, "set", denied)
    await _refused(world)
    await _refused(world)
    assert world.key_reads == 0


@pytest.mark.asyncio
async def test_bad_signature_under_refreshed_key_never_drives_revocation_read(world):
    world.keys["backend"] = world.new_did
    # A certificate naming the current key whose signature fails is not a
    # superseded certificate: it keeps the plain signature refusal.
    assert (
        await _refused(
            world,
            cert_patch={"signature": sign_message(world.member, b"wrong certificate")},
        )
        == "bad_signature"
    )
    assert world.key_reads == 1
    assert world.revocation_reads == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers_patch,cert_patch",
    [
        ({"X-AWID-Team-Certificate": "not-base64"}, {}),
        ({}, {"version": 99}),
        ({}, {"certificate_id": ""}),
        ({"X-AWEB-Timestamp": "2000-01-01T00:00:00Z"}, {}),
    ],
)
async def test_non_signature_refusals_never_refresh(world, headers_patch, cert_patch):
    await _refused(world, headers_patch=headers_patch, cert_patch=cert_patch)
    assert world.key_reads == 0


@pytest.mark.asyncio
async def test_unknown_team_has_only_its_existing_discovery_read(world):
    assert await _refused(world, name="missing") == "unknown_team"
    assert world.key_reads == 1


@pytest.mark.asyncio
async def test_cached_revocation_never_triggers_key_refresh(world):
    key = world.registry._team_revocations_cache_key(world.domain, "backend")
    await world.redis.delete(key)
    world.revoked = ["cert-001"]
    await world.registry.get_team_revocations(world.domain, "backend")
    assert (await _refused(world, signer="old"))["code"] == "certificate_revoked"
    assert world.key_reads == 0
