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
import time

import httpx
import pytest
from awid.did import did_from_public_key
from awid.pagination import MAX_LIMIT
from awid.registry import CachedRegistryClient
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, running_registry
from nacl.signing import SigningKey
from redis.asyncio import Redis
from rotation_race_harness import _blocked_backend

DOMAIN = "late.example"
NAME = "ops"
TEAM_ID = f"{NAME}:{DOMAIN}"
LATE = "late-commit"


def _did_key(key: SigningKey) -> str:
    return did_from_public_key(bytes(key.verify_key))


def _certificate(team_key: SigningKey, certificate_id: str) -> dict:
    cert = {
        "version": 1,
        "certificate_id": certificate_id,
        "team_id": TEAM_ID,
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


async def _second_boundary():
    # fetched_at counts whole seconds; start the next step in a later one.
    await asyncio.sleep(1.1 - (time.time() % 1.0))


@pytest.mark.asyncio
async def test_a_revocation_committed_mid_scan_is_not_claimed_as_seen(
    test_db_factory,
):
    database = await test_db_factory.create_db(suffix="revocation_late_commit")
    async with (
        Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis,
        running_registry(database.config.get_dsn(), redis=redis) as registry,
    ):
        team_key = SigningKey.generate()
        await registry.add_team(TEAM_ID, _did_key(team_key))
        early = [f"early-{n:03d}" for n in range(MAX_LIMIT + 1)]
        for certificate_id in [LATE, *early]:
            await registry.add_certificate(
                _certificate(team_key, certificate_id), team_key=team_key
            )

        release = asyncio.Event()

        async def hold_late_row():
            # A row lock only, as any concurrent writer of that row holds it.
            async with registry.db.transaction() as hold:
                await hold.execute(
                    "SELECT 1 FROM {{tables.team_certificates}}"
                    " WHERE certificate_id = $1 FOR UPDATE",
                    LATE,
                )
                pid = await hold.fetch_value("SELECT pg_backend_pid()")
                holder_pid.set_result(pid)
                await release.wait()

        holder_pid = asyncio.get_running_loop().create_future()
        async with asyncio.TaskGroup() as tasks:
            holder = tasks.create_task(hold_late_row())
            blocker = await holder_pid
            # The late revocation's transaction begins now, so its revoked_at
            # is earlier than every revocation below; its write waits.
            late = tasks.create_task(registry.revoke(LATE))
            await _blocked_backend(registry.db, blocked_by=blocker, request=late)
            await _second_boundary()
            for certificate_id in early:
                await registry.revoke(certificate_id)

            committed_at: list[int] = []

            async def between_pages():
                await _second_boundary()
                release.set()
                await late
                committed_at.append(int(time.time()))
                await _second_boundary()

            client = CachedRegistryClient(
                REGISTRY_URL,
                redis,
                transport=PausingTransport(registry.transport, between_pages),
                domain_registry_resolver=lambda domain: _registry_url(),
            )
            try:
                revocations = await client.get_team_revocations(DOMAIN, NAME)
            finally:
                await client.aclose()
            await holder

        keys = [
            key
            async for key in redis.scan_iter(
                match=f"awid:registry_cache:v3:team_revocations:*{DOMAIN}/{NAME}*"
            )
            if not key.endswith((":membership", ":membership-meta"))
        ]
        assert len(keys) == 1, keys
        entry = json.loads(await redis.get(keys[0]))
        await redis.delete(*keys, f"{keys[0]}:membership", f"{keys[0]}:membership-meta")

    assert set(early) <= revocations
    assert committed_at, "the late revocation never committed"
    # The scenario: the late row sorted behind the cursor, so this scan missed
    # it. That is allowed; claiming to have seen past its commit is not.
    assert LATE not in revocations
    assert entry["fetched_at"] < committed_at[0], (entry, committed_at)


async def _registry_url():
    return REGISTRY_URL
