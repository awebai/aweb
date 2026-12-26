"""One certificate's standing from its exact status read, cached per certificate.

The read a consumer makes about one specific certificate (aweb-adyx.10.4,
Antares 898bfa0a): one bounded status lookup, answered for public and private
teams alike (docs/awid-sot.md, the narrow anonymous status exception), cached
by answering registry and certificate, and never the team's revocation or
certificate list.
"""

from __future__ import annotations

import json
import os
from contextlib import aclosing
from uuid import uuid4

import httpx
import pytest
from awid.did import did_from_public_key
from awid.registry import (
    CachedRegistryClient,
    RegistryClient,
    RegistryError,
    RegistryThrottled,
    TeamCertificateStanding,
)
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, TeamVisibility, running_registry
from nacl.signing import SigningKey
from redis.asyncio import Redis

NAME = "ops"


def _did_key(key: SigningKey) -> str:
    return did_from_public_key(bytes(key.verify_key))


def _certificate(team_id: str, team_key: SigningKey, certificate_id: str) -> dict:
    cert = {
        "version": 1,
        "certificate_id": certificate_id,
        "team_id": team_id,
        "team_did_key": _did_key(team_key),
        "member_did_key": _did_key(SigningKey.generate()),
        "alias": certificate_id,
        "lifetime": "persistent",
        "issued_at": "2026-01-01T00:00:00Z",
    }
    cert["signature"] = sign_message(bytes(team_key), canonical_json_bytes(cert))
    return cert


def _paths(calls):
    return [call.url.path.rsplit("/", 2)[-2:] for call in calls]


@pytest.mark.asyncio
@pytest.mark.parametrize("visibility", [TeamVisibility.PUBLIC, TeamVisibility.PRIVATE])
async def test_certificate_standing_is_one_status_read_cached_per_certificate(
    test_db_factory, visibility
):
    domain = f"standing-{uuid4().hex}.example"
    team_id = f"{NAME}:{domain}"
    database = await test_db_factory.create_db(suffix="certificate_standing")
    async with (
        Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
    ):
        team_key = SigningKey.generate()
        await registry.add_team(team_id, _did_key(team_key), visibility=visibility)
        for certificate_id in ("kept", "dropped"):
            await registry.add_certificate(
                _certificate(team_id, team_key, certificate_id), team_key=team_key
            )
        await registry.revoke("dropped")

        async def resolve(_domain):
            return REGISTRY_URL

        # No service token and no team key: the status read is anonymous.
        client = CachedRegistryClient(
            REGISTRY_URL,
            redis,
            transport=registry.transport,
            domain_registry_resolver=resolve,
        )
        try:
            async with aclosing(client):
                registry.transport.calls.clear()
                kept = await client.team_certificate_standing(domain, NAME, "kept")
                dropped = await client.team_certificate_standing(
                    domain, NAME, "dropped"
                )
                missing = await client.team_certificate_standing(
                    domain, NAME, "never-registered"
                )
                first = list(registry.transport.calls)
                registry.transport.calls.clear()
                again = await client.team_certificate_standing(domain, NAME, "kept")
                cached = list(registry.transport.calls)
        finally:
            own = [k async for k in redis.scan_iter(match=f"*{domain}*")]
            if own:
                await redis.delete(*own)

    assert (kept, dropped, missing, again) == (
        TeamCertificateStanding.ACTIVE,
        TeamCertificateStanding.REVOKED,
        TeamCertificateStanding.UNREGISTERED,
        TeamCertificateStanding.ACTIVE,
    )
    status_reads = [p for p in _paths(first) if p[-1] == "status"]
    assert len(status_reads) == 3, _paths(first)
    assert not [p for p in _paths(first) if p[-1] in ("revocations", "certificates")]
    # The second read of the same certificate is the cached answer.
    assert not [p for p in _paths(cached) if p[-1] == "status"], _paths(cached)


@pytest.mark.asyncio
async def test_an_unavailable_status_read_is_an_error_not_a_standing(test_db_factory):
    domain = f"standing-{uuid4().hex}.example"
    team_id = f"{NAME}:{domain}"
    database = await test_db_factory.create_db(suffix="certificate_standing_down")
    async with (
        Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
    ):
        team_key = SigningKey.generate()
        await registry.add_team(team_id, _did_key(team_key))
        await registry.add_certificate(
            _certificate(team_id, team_key, "kept"), team_key=team_key
        )

        async def resolve(_domain):
            return REGISTRY_URL

        def status_down(request, response):
            if request.url.path.endswith("/status"):
                return httpx.Response(503, json={"detail": "unavailable"})
            return None

        client = CachedRegistryClient(
            REGISTRY_URL,
            redis,
            transport=registry.transport,
            domain_registry_resolver=resolve,
        )
        registry.transport.fault = status_down
        try:
            async with aclosing(client):
                with pytest.raises(Exception) as raised:
                    await client.team_certificate_standing(domain, NAME, "kept")
        finally:
            registry.transport.fault = None
            own = [k async for k in redis.scan_iter(match=f"*{domain}*")]
            if own:
                await redis.delete(*own)

    assert getattr(raised.value, "status_code", None) == 503, raised.value


@pytest.mark.asyncio
async def test_a_cached_standing_is_current_as_of_its_read_start(
    test_db_factory, monkeypatch
):
    # Freshness ages from before acquisition: a slow status read must not
    # extend the cached answer's window (coordination 9db0185f).
    from awid import registry as registry_module

    clock = [2_000_000]
    monkeypatch.setattr(registry_module, "_cache_now", lambda: clock[0])
    domain = f"standing-{uuid4().hex}.example"
    team_id = f"{NAME}:{domain}"
    database = await test_db_factory.create_db(suffix="certificate_standing_age")
    async with (
        Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
    ):
        team_key = SigningKey.generate()
        await registry.add_team(team_id, _did_key(team_key))
        await registry.add_certificate(
            _certificate(team_id, team_key, "kept"), team_key=team_key
        )

        async def resolve(_domain):
            return REGISTRY_URL

        def slow_status(request, response):
            if request.url.path.endswith("/status"):
                clock[0] += 5
            return None

        client = CachedRegistryClient(
            REGISTRY_URL,
            redis,
            transport=registry.transport,
            domain_registry_resolver=resolve,
        )
        registry.transport.fault = slow_status
        try:
            async with aclosing(client):
                started = clock[0]
                await client.team_certificate_standing(domain, NAME, "kept")
            keys = [
                k
                async for k in redis.scan_iter(
                    match=f"*team_certificate_status*{domain}/{NAME}*"
                )
            ]
            assert len(keys) == 1, keys
            entry = json.loads(await redis.get(keys[0]))
        finally:
            registry.transport.fault = None
            own = [k async for k in redis.scan_iter(match=f"*{domain}*")]
            if own:
                await redis.delete(*own)

    assert entry["fetched_at"] == started, (entry, started)


@pytest.mark.asyncio
async def test_pinned_budgeted_status_preserves_response_and_one_lookup(
    test_db_factory,
):
    domain = f"standing-{uuid4().hex}.example"
    team_id = f"{NAME}:{domain}"
    database = await test_db_factory.create_db(suffix="certificate_status_pinned")
    async with running_registry(database.config.get_dsn()) as registry:
        team_key = SigningKey.generate()
        team_did_key = _did_key(team_key)
        await registry.add_team(team_id, team_did_key)
        for certificate_id in ("kept", "dropped"):
            await registry.add_certificate(
                _certificate(team_id, team_key, certificate_id), team_key=team_key
            )
        await registry.revoke("dropped")
        registry.transport.calls.clear()

        async def unexpected_resolution(domain):
            pytest.fail(f"resolved {domain} despite an explicit registry origin")

        async with aclosing(
            RegistryClient(
                "https://configured-registry.example",
                transport=registry.transport,
                domain_registry_resolver=unexpected_resolution,
            )
        ) as client:

            async def read(certificate_id, *, budgeted=True):
                return await client.get_team_certificate_status_fresh(
                    domain,
                    NAME,
                    certificate_id,
                    registry_url=REGISTRY_URL,
                    budgeted=budgeted,
                )

            active = await read("kept")
            assert active == {
                "team_id": team_id,
                "team_did_key": team_did_key,
                "status": "active",
                "revoked_at": None,
                "replaced_by": None,
                "not_trusted_since": None,
                "said_at": None,
            }
            revoked = await read("dropped")
            assert revoked["team_id"] == team_id
            assert revoked["team_did_key"] == team_did_key
            assert revoked["status"] == "revoked"
            assert isinstance(revoked["revoked_at"], str)

            wire_timestamps = (
                "2026-12-11T14:35:00Z",
                "2026-12-11T20:05:00+05:30",
                "2026-12-11T14:35:00.125Z",
                "2026-12-11t14:35:00z",
            )
            responses = iter(wire_timestamps)

            def with_timestamp(_request, response):
                return httpx.Response(
                    200, json={**response.json(), "revoked_at": next(responses)}
                )

            registry.transport.fault = with_timestamp
            for timestamp in wire_timestamps:
                assert await read("dropped") == {**revoked, "revoked_at": timestamp}
            registry.transport.fault = None
            assert await read("missing") is None

            def unrelated_not_found(_request, _response):
                return httpx.Response(404, json={"detail": "Not Found"})

            registry.transport.fault = unrelated_not_found
            with pytest.raises(RegistryError) as unrelated:
                await read("kept")
            assert unrelated.value.status_code == 404
            assert unrelated.value.body == {"detail": "Not Found"}
            assert await read("kept", budgeted=False) is None

            def throttled(_request, _response):
                return httpx.Response(429, headers={"Retry-After": "0"})

            registry.transport.fault = throttled
            with pytest.raises(RegistryThrottled) as limited:
                await read("kept")
            assert limited.value.attempts == 1

        assert [str(call.url) for call in registry.transport.calls] == [
            f"{REGISTRY_URL}/v1/namespaces/{domain}/teams/{NAME}/certificates/{certificate_id}/status"
            for certificate_id in (
                "kept",
                "dropped",
                *(("dropped",) * len(wire_timestamps)),
                "missing",
                "kept",
                "kept",
                "kept",
            )
        ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_answer",
    [
        "null",
        "invalid-json",
        "non-object",
        "duplicate-member",
        "duplicate-not-found-detail",
        "missing-key",
        "invalid-did",
        "invalid-revoked-at",
        "unzoned-revoked-at",
        "missing-seconds",
        "invalid-offset-minutes",
        "invalid-calendar-date",
        "missing-revoked-at",
        "wrong-team",
        "inconsistent",
    ],
)
async def test_unreadable_budgeted_status_is_unavailable_and_never_cached(
    test_db_factory, bad_answer
):
    domain = f"standing-{uuid4().hex}.example"
    team_id = f"{NAME}:{domain}"
    database = await test_db_factory.create_db(suffix="certificate_status_unreadable")
    async with (
        Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
    ):
        team_key = SigningKey.generate()
        await registry.add_team(team_id, _did_key(team_key))
        await registry.add_certificate(
            _certificate(team_id, team_key, "kept"), team_key=team_key
        )

        async def resolve(_domain):
            return REGISTRY_URL

        def corrupt_status(request, response):
            if not request.url.path.endswith("/status") or response.status_code != 200:
                return None
            if bad_answer == "invalid-json":
                return httpx.Response(200, content=b"{")
            if bad_answer == "null":
                return httpx.Response(200, content=b"null")
            if bad_answer == "non-object":
                return httpx.Response(200, json=[])
            if bad_answer == "duplicate-member":
                return httpx.Response(
                    200, content=b'{"status":"revoked",' + response.content[1:]
                )
            if bad_answer == "duplicate-not-found-detail":
                return httpx.Response(
                    404,
                    content=b'{"detail":"Not Found","detail":"Certificate not found"}',
                )
            status = response.json()
            if bad_answer == "invalid-did":
                status["team_did_key"] = "did:key:zInvalid"
            elif bad_answer == "invalid-revoked-at":
                status.update(status="revoked", revoked_at="invalid")
            elif bad_answer == "unzoned-revoked-at":
                status.update(status="revoked", revoked_at="2026-01-01T00:00:00")
            elif bad_answer == "missing-seconds":
                status.update(status="revoked", revoked_at="2026-12-11T14:35Z")
            elif bad_answer == "invalid-offset-minutes":
                status.update(status="revoked", revoked_at="2026-12-11T14:35:00+01:60")
            elif bad_answer == "invalid-calendar-date":
                status.update(status="revoked", revoked_at="2026-02-30T14:35:00Z")
            elif bad_answer == "missing-key":
                del status["team_did_key"]
            elif bad_answer == "missing-revoked-at":
                del status["revoked_at"]
            elif bad_answer == "wrong-team":
                status["team_id"] = f"other:{domain}"
            elif bad_answer == "inconsistent":
                status["status"] = "revoked"
            return httpx.Response(200, json=status)

        registry.transport.calls.clear()
        registry.transport.fault = corrupt_status
        async with (
            aclosing(
                RegistryClient(
                    REGISTRY_URL,
                    transport=registry.transport,
                    domain_registry_resolver=resolve,
                )
            ) as direct,
            aclosing(
                CachedRegistryClient(
                    REGISTRY_URL,
                    redis,
                    transport=registry.transport,
                    domain_registry_resolver=resolve,
                )
            ) as cached,
        ):
            with pytest.raises(RegistryError) as raw_error:
                await direct.get_team_certificate_status_fresh(
                    domain, NAME, "kept", registry_url=REGISTRY_URL, budgeted=True
                )
            ambiguous_404 = bad_answer == "duplicate-not-found-detail"
            assert raw_error.value.status_code == (404 if ambiguous_404 else 502)
            for client in (direct, cached):
                with pytest.raises(RegistryError) as standing_error:
                    await client.team_certificate_standing(domain, NAME, "kept")
                assert standing_error.value.status_code == (
                    503 if ambiguous_404 else 502
                )

            read_unbudgeted = ambiguous_404 or bad_answer == "missing-seconds"
            if read_unbudgeted:
                unbudgeted = await direct.get_team_certificate_status_fresh(
                    domain, NAME, "kept", registry_url=REGISTRY_URL
                )
                if ambiguous_404:
                    assert unbudgeted is None
                else:
                    assert unbudgeted["revoked_at"] == "2026-12-11T14:35Z"
            registry.transport.fault = None
            assert (
                await cached.team_certificate_standing(domain, NAME, "kept")
                is TeamCertificateStanding.ACTIVE
            )

        assert _paths(registry.transport.calls) == [["kept", "status"]] * (
            5 if read_unbudgeted else 4
        )
