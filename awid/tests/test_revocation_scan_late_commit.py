"""A cached revocation set claims only what its scan could have seen.

Revocations page by (revoked_at, id), and revoked_at is the writing
transaction's start time. A revocation whose transaction began before others
but commits while a scan is between pages sorts behind the scan's cursor, so
that scan misses it. The scan is still complete as of the moment it began:
every revocation committed before then is visible to every page. The cache
must not stamp the set as current as of any later moment (docs/aweb-sot.md:
fresh 60 s, stale 60 s, measured from fetched_at).
"""

from __future__ import annotations

import asyncio
import json
import os
from uuid import uuid4

import httpx
import pytest
from awid import registry as registry_module
from awid.did import did_from_public_key
from awid.pagination import MAX_LIMIT
from awid.registry import CachedRegistryClient, RegistryClient
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, running_registry
from nacl.signing import SigningKey
from redis.asyncio import Redis
from rotation_race_harness import _blocked_backend

NAME = "ops"
LATE = "late-commit"
# Every wait on the interleaving is bounded: a missed step fails, never hangs.
STEP_SECONDS = 30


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


class PausingTransport(httpx.AsyncBaseTransport):
    """The registry's own transport, holding the client after one page.

    It changes no request or response; it only waits, after the first
    revocations page arrives, for `between_pages` to finish.
    """

    def __init__(self, inner, between_pages):
        self._inner = inner
        self._between_pages = between_pages
        self._paused = False

    async def handle_async_request(self, request):
        response = await self._inner.handle_async_request(request)
        if request.url.path.endswith("/revocations") and not self._paused:
            self._paused = True
            await response.aread()
            await self._between_pages()
        return response


@pytest.mark.asyncio
async def test_a_revocation_committed_mid_scan_is_not_claimed_as_seen(
    test_db_factory, monkeypatch
):
    # The cache's evidence clock, advanced by the test at each step, so the
    # order of scan start, late commit and scan end is exact without sleeping
    # while the late revocation waits (the registry's lock_timeout is 5 s).
    clock = [1_000_000]
    monkeypatch.setattr(registry_module, "_cache_now", lambda: clock[0])
    # A domain of its own, so no earlier or concurrent run's cache entry can
    # answer this read without its scan.
    domain = f"late-{uuid4().hex}.example"
    team_id = f"{NAME}:{domain}"
    key_pattern = f"awid:registry_cache:v3:team_revocations:*{domain}/{NAME}*"
    database = await test_db_factory.create_db(suffix="revocation_late_commit")
    async with (
        Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
    ):
        try:
            team_key = SigningKey.generate()
            await registry.add_team(team_id, _did_key(team_key))
            # The first page (MAX_LIMIT rows) must end on a revocation newer
            # than the late one, with a second page after it. So MAX_LIMIT - 1
            # revocations commit before the late transaction begins and two
            # after; only those two run while the late row waits, well inside
            # the registry's 5 s lock_timeout.
            older = [f"older-{n:03d}" for n in range(MAX_LIMIT - 1)]
            newer = ["newer-0", "newer-1"]
            for certificate_id in [LATE, *older, *newer]:
                await registry.add_certificate(
                    _certificate(team_id, team_key, certificate_id),
                    team_key=team_key,
                )
            gate = asyncio.Semaphore(3)

            async def revoke(certificate_id):
                async with gate:
                    await registry.revoke(certificate_id)

            async with asyncio.TaskGroup() as batch:
                for certificate_id in older:
                    batch.create_task(revoke(certificate_id))

            release = asyncio.Event()
            holder_pid = asyncio.get_running_loop().create_future()

            async def hold_late_row():
                # A row lock only, as any concurrent writer of that row holds it.
                async with registry.db.transaction() as hold:
                    await hold.execute(
                        "SELECT 1 FROM {{tables.team_certificates}}"
                        " WHERE certificate_id = $1 FOR UPDATE",
                        LATE,
                    )
                    holder_pid.set_result(
                        await hold.fetch_value("SELECT pg_backend_pid()")
                    )
                    async with asyncio.timeout(STEP_SECONDS):
                        await release.wait()

            committed_at: list[int] = []
            # The late revocation's client waits as long as the interleaving's
            # own bound, not the SDK's 5 s. It is closed after every task that
            # uses it has finished, on every exit.
            late_client = RegistryClient(
                registry_url=REGISTRY_URL,
                transport=registry.transport,
                timeout_seconds=STEP_SECONDS,
            )
            try:
                async with asyncio.TaskGroup() as tasks:
                    holder = tasks.create_task(hold_late_row())
                    try:
                        async with asyncio.timeout(STEP_SECONDS):
                            blocker = await holder_pid
                        # The late revocation's transaction begins now, so its
                        # revoked_at is earlier than the newer revocations';
                        # its write waits on the held row.
                        late = tasks.create_task(
                            late_client.revoke_team_certificate(
                                domain,
                                NAME,
                                team_controller_signing_key=bytes(team_key),
                                certificate_id=LATE,
                            )
                        )
                        await _blocked_backend(
                            registry.db, blocked_by=blocker, request=late
                        )
                        for certificate_id in newer:
                            await registry.revoke(certificate_id)

                        async def between_pages():
                            clock[0] += 1
                            release.set()
                            async with asyncio.timeout(STEP_SECONDS):
                                await late
                            committed_at.append(clock[0])
                            clock[0] += 1

                        client = CachedRegistryClient(
                            REGISTRY_URL,
                            redis,
                            transport=PausingTransport(
                                registry.transport, between_pages
                            ),
                            domain_registry_resolver=lambda _domain: _registry_url(),
                        )
                        try:
                            async with asyncio.timeout(STEP_SECONDS):
                                revocations = await client.get_team_revocations(
                                    domain, NAME
                                )
                        finally:
                            await client.aclose()
                    finally:
                        release.set()
                    await holder
            finally:
                await late_client.aclose()

            keys = [
                key
                async for key in redis.scan_iter(match=key_pattern)
                if not key.endswith((":membership", ":membership-meta"))
            ]
            assert len(keys) == 1, keys
            entry = json.loads(await redis.get(keys[0]))
        finally:
            own = [key async for key in redis.scan_iter(match=key_pattern)]
            if own:
                await redis.delete(*own)

    assert committed_at, "the scan never paused between its pages"
    assert set(older) | set(newer) <= revocations
    # The scenario: the late row sorted behind the cursor, so this scan missed
    # it. That is allowed; claiming to have seen past its commit is not.
    assert LATE not in revocations
    assert entry["fetched_at"] < committed_at[0], (entry, committed_at)


async def _registry_url():
    return REGISTRY_URL
