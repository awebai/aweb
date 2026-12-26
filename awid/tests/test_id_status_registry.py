"""A domain's ID status is read at the registry its ``_awid`` record names.

Only DNS answers, resolved addresses and the last step of a request are the
test's own; the choice of registry, the address policy and the verification
of what came back are the SDK's.
"""

from types import SimpleNamespace

import dns.asyncresolver
import dns.exception
import httpx
import pytest

from awid.external_registry import SystemHostResolver
from awid.id_certificates import verify_id_chain
from awid.registry import CachedRegistryClient, RegistryClient
from test_cross_registry_python_verifier import BUNDLE, CASE, STATUS, NoCache

HOME, OTHER = "https://registry.home.example", "https://registry.other.example"
FROZEN = "https://api.awid.ai"
TOKEN = "a-home-registry-service-token-of-more-than-32-bytes"
CONTROLLER = next(
    epoch["did_key"]
    for epoch in reversed(STATUS["namespace"]["epochs"])
    if epoch["retired_at"] is None
)


@pytest.fixture
def world(monkeypatch):
    """The domain's record, the addresses of every host, and what was asked."""
    state = SimpleNamespace(names=None, dns_down=False, address="1.1.1.1")
    state.lookups, state.asked = 0, []

    async def lookup(name, kind):
        state.lookups += 1
        if state.dns_down:
            raise dns.exception.Timeout()
        assert (name, kind) == (f"_awid.{STATUS['domain']}", "TXT")
        named = f" registry={state.names};" if state.names else ""
        text = f"awid=v1; controller={CONTROLLER};{named}"
        return [SimpleNamespace(strings=[text.encode()])]

    async def resolve_all(self, hostname):
        return (state.address,)

    async def send(self, request):
        state.asked.append(
            (request.headers["Host"], request.headers.get("X-AWID-Service-Token"))
        )
        if request.method == "GET":
            return httpx.Response(404)
        return httpx.Response(200, json=STATUS)

    monkeypatch.setattr(dns.asyncresolver, "resolve", lookup)
    monkeypatch.setattr(SystemHostResolver, "resolve_all", resolve_all)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    return state


@pytest.fixture(params=[RegistryClient, CachedRegistryClient])
def build(request):
    def make(configured):
        args = (NoCache(),) if request.param is CachedRegistryClient else ()
        return request.param(configured, *args, service_token=TOKEN)

    return make


async def status(client):
    evidence = await client.id_chain_evidence(
        BUNDLE, CASE["subject"], domain=STATUS["domain"]
    )
    verdict = verify_id_chain(
        BUNDLE, subject=CASE["subject"], evidence=evidence, domain=STATUS["domain"]
    )
    return evidence, verdict


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "configured, named, origin, asked",
    [
        # Another registry is never given the service token.
        (HOME, OTHER, OTHER, ("registry.other.example", None)),
        (HOME, HOME, HOME, ("registry.home.example", TOKEN)),
        (HOME, None, HOME, ("registry.home.example", TOKEN)),
        (FROZEN, FROZEN, FROZEN, ("api.awid.ai", TOKEN)),
    ],
)
async def test_the_status_is_read_where_the_record_says(
    world, build, configured, named, origin, asked
):
    world.names = named
    client = build(configured)
    try:
        evidence, verdict = await status(client)
    finally:
        await client.aclose()
    assert verdict == CASE["expected"]
    assert evidence.registry_origin == origin
    assert (world.asked, world.lookups) == ([asked], 1)


@pytest.mark.asyncio
@pytest.mark.parametrize("why", ["frozen", "dns down", "private address"])
async def test_the_home_registry_does_not_answer_for_another(world, build, why):
    world.names = FROZEN if why == "frozen" else OTHER
    world.dns_down = why == "dns down"
    if why == "private address":
        world.address = "10.0.0.5"
    client = build(HOME)
    try:
        _, verdict = await status(client)
    finally:
        await client.aclose()
    assert verdict["reason"] == "evidence_unavailable"
    assert world.asked == []


@pytest.mark.asyncio
async def test_a_domains_other_facts_are_read_where_its_id_status_is(world, build):
    world.names = OTHER
    client = build(HOME)
    try:
        assert await client.get_namespace(STATUS["domain"]) is None
    finally:
        await client.aclose()
    # And that registry is not shown what the home one trusts us by.
    assert world.asked == [("registry.other.example", None)]
