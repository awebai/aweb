"""A registry that throttles the sender's identity, on a signed installation GET.

Real HTTP aweb and AWID, PostgreSQL and Redis. Only the registry's answer to
the key read is replaced, in the transport between the two services.
"""

import asyncio
import json
import math
from types import SimpleNamespace

import httpx
import pytest
import pytest_asyncio
from awid.did import did_from_public_key
from awid.registry_types import RegistryThrottled
from messaging_actor_support import admit_privacy_actor
from nacl.signing import SigningKey
from request_signing import team_auth
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401

from aweb.identity_binding import observe_identity_binding
from aweb.service_errors import IdentityBindingError

__all__ = ["privacy_app"]

pytestmark = pytest.mark.asyncio

PATH = "/v1/apps/lfteam-secrets/installation"


@pytest_asyncio.fixture
async def world(privacy_app):
    """A member with a permanent ID, whose next request reads the registry."""
    env = privacy_app
    member = await admit_privacy_actor(
        env, "bob", member_alias="dana", address="example.test/dana", new_identity=True
    )
    env.app.state.identity_binding_cache.clear()
    transport = env.registry.transport
    value = SimpleNamespace(env=env, member=member, answer=None, key_reads=0)

    def key_answer(request, response):
        if request.url.path != f"/v1/did/{member.stable_id}/key":
            return None
        value.key_reads += 1
        return value.answer(response) if value.answer else None

    transport.fault = key_answer
    yield value
    transport.fault = None


def refusal(status, **headers):
    return lambda _: httpx.Response(
        status, headers=headers, json={"detail": "private upstream body"}
    )


async def installation_get(world, *, signing_key=None):
    member = world.member
    return await world.env.client.get(
        PATH,
        params={"team_id": TEAM},
        auth=team_auth(signing_key or member.sk, member.did, TEAM, member.certificate),
    )


UNAVAILABLE = {
    "detail": "identity_binding_unavailable",
    "message": "Identity verification is unavailable. Retry when the identity registry is available.",
}


# An installation that was looked for and is absent answers 404, so any other
# status below was decided before the installation was read.
async def test_authenticated_absent_installation_remains_404(world):
    response = await installation_get(world)
    assert response.status_code == 404, response.text
    assert "Retry-After" not in response.headers
    assert world.key_reads == 1


async def test_authenticated_installation_throttle_preserves_the_hint(world):
    world.answer = refusal(429, **{"Retry-After": "53"})
    response = await installation_get(world)
    assert (response.status_code, response.json()) == (503, UNAVAILABLE)
    assert response.headers.get("Retry-After") == "53"
    assert "private upstream body" not in response.text
    assert world.key_reads == 1  # The SDK does not sleep past its own bound.
    assert not world.env.app.state.identity_binding_cache


async def test_generic_registry_failure_remains_503_without_hint(world):
    world.answer = refusal(503)
    response = await installation_get(world)
    assert (response.status_code, response.json()) == (503, UNAVAILABLE)
    assert "Retry-After" not in response.headers


async def test_identity_mismatch_remains_403(world):
    other = did_from_public_key(bytes(SigningKey.generate().verify_key))
    world.answer = lambda response: httpx.Response(
        200, json={**json.loads(response.content), "current_did_key": other}
    )
    response = await installation_get(world)
    assert (response.status_code, response.json()) == (
        403,
        {
            "detail": "identity_binding_mismatch",
            "message": "The claimed identity and signing key do not match. Check the identity and its current public-key binding, then correct the request and retry.",
        },
    )
    assert "Retry-After" not in response.headers


async def test_forged_request_does_not_read_the_registry(world):
    forger = bytes(SigningKey.generate())
    response = await installation_get(world, signing_key=forger)
    assert response.status_code == 401
    assert world.key_reads == 0


@pytest.mark.parametrize(
    "delay,header",
    [
        (53.2, "54"),
        (0, "1"),
        (1e300, str(math.ceil(1e300))),
        (None, None),
        (-1, None),
        (float("inf"), None),
        (float("nan"), None),
    ],
    ids=["fractional", "zero", "huge", "missing", "negative", "infinite", "nan"],
)
async def test_only_sanitized_throttle_hint_is_exposed(delay, header):
    class Throttled:
        async def resolve_key_fresh(self, identity):
            raise RegistryThrottled(
                retry_after_seconds=delay, attempts=1, reason="elapsed_budget"
            )

    with pytest.raises(IdentityBindingError) as caught:
        await observe_identity_binding(
            Throttled(), did_key="did:key:subject", did_aw="did:aw:subject"
        )
    assert (caught.value.status_code, caught.value.detail) == (
        503,
        "identity_binding_unavailable",
    )
    assert (caught.value.headers or {}).get("Retry-After") == header


async def test_cancelled_registry_observation_is_not_converted_to_503():
    class Cancelled:
        async def resolve_key_fresh(self, identity):
            raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await observe_identity_binding(
            Cancelled(), did_key="did:key:subject", did_aw="did:aw:subject"
        )
