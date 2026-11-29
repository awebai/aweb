"""Signed range conformance against committed PostgreSQL credential changes."""

import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from nacl.signing import VerifyKey

from awid.did import generate_keypair
from awid_service import standing_feed
from rotation_race_harness import _blocked_backend
from test_attestation_record_routes import register_certificate
from test_standing_feed_transactions import (
    _APPEND_LOCK,
    _install_append_pause,
    _revoke,
    _standing_handle,
)


_ISSUER = "https://registry.example"
_OBSERVATION = datetime(2026, 11, 29, 10, 15, 0, 999999, tzinfo=timezone.utc)


def _encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _claims(range_response, public_key):
    claims = dict(range_response)
    signature = claims.pop("signature")
    raw = base64.urlsafe_b64decode(signature + "==")
    assert len(raw) == 64 and signature == _encoded(raw)
    body = json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    VerifyKey(public_key).verify(b"aweb.revocation-feed/1\n" + body.encode(), raw)
    return claims


@pytest.mark.asyncio
async def test_signed_range_pages_and_empty_idle_use_one_wire_shape(controller_app):
    env = controller_app
    seed, public = generate_keypair()
    first = (await register_certificate(env))["certificate_id"]
    second = (await register_certificate(env))["certificate_id"]
    first_handle = _encoded(await _standing_handle(env.db, first))
    second_handle = _encoded(await _standing_handle(env.db, second))
    assert (await _revoke(env, first)).status_code == 200
    assert (await _revoke(env, second)).status_code == 200

    async def read(after, observed=_OBSERVATION):
        return await standing_feed.read_signed_range(
            env.db,
            issuer=_ISSUER,
            signing_key=seed,
            after=after,
            limit=1,
            clock=lambda: observed,
        )

    partial = _claims(await read(0), public)
    assert partial == {
        "issuer": _ISSUER,
        "after": "0",
        "cut": "1",
        "handles": [first_handle],
        "observed_at": None,
    }
    tail = _claims(await read(1), public)
    assert tail == {
        "issuer": _ISSUER,
        "after": "1",
        "cut": "2",
        "handles": [second_handle],
        "observed_at": "2026-11-29T10:15:00Z",
    }
    idle = _claims(await read(2, _OBSERVATION + timedelta(seconds=3)), public)
    assert idle == {
        "issuer": _ISSUER,
        "after": "2",
        "cut": "2",
        "handles": [],
        "observed_at": "2026-11-29T10:15:03Z",
    }
    with pytest.raises(ValueError, match="after"):
        await read(3)


@pytest.mark.asyncio
async def test_signed_head_stays_at_the_visible_prefix_while_append_is_held(
    controller_app,
):
    env = controller_app
    seed, public = generate_keypair()
    certificate = (await register_certificate(env))["certificate_id"]
    handle = _encoded(await _standing_handle(env.db, certificate))
    await _install_append_pause(env.db, first_id=certificate, abort_first=False)

    async def read():
        return await standing_feed.read_signed_range(
            env.db,
            issuer=_ISSUER,
            signing_key=seed,
            after=0,
            limit=1,
            clock=lambda: _OBSERVATION,
        )

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as gate:
            await gate.fetch_value(
                "SELECT pg_advisory_xact_lock($1::bigint)", _APPEND_LOCK
            )
            gate_pid = await gate.fetch_value("SELECT pg_backend_pid()")
            revoke = tasks.create_task(_revoke(env, certificate))
            await _blocked_backend(env.db, blocked_by=gate_pid, request=revoke)
            # A reader can finish while the actual writer holds the head.
            async with asyncio.timeout(5):
                held = _claims(await read(), public)
            assert held == {
                "issuer": _ISSUER,
                "after": "0",
                "cut": "0",
                "handles": [],
                "observed_at": "2026-11-29T10:15:00Z",
            }

    assert revoke.result().status_code == 200
    committed = _claims(await read(), public)
    assert committed == {
        "issuer": _ISSUER,
        "after": "0",
        "cut": "1",
        "handles": [handle],
        "observed_at": "2026-11-29T10:15:00Z",
    }
