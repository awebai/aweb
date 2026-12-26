"""Which registry a server asks for a domain: the one that the domain's record
names, else the server's own. The look-ups are real DNS packets.

test-vectors/trust/registry-asked-v1.json holds the rule for every reader. A
server is a reader without an address or a team of its own: it pins no domain,
and asks its own registry where a domain names none.
"""

from __future__ import annotations

import json
import os
from contextlib import aclosing
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from redis.asyncio import Redis

from awid.registry import (
    CachedRegistryClient,
    RegistryClient,
    RegistryDiscovery,
    RegistryError,
)
from awid_service.testing_dns import FAILS, names

VECTORS = json.loads(
    (
        Path(__file__).parents[2] / "test-vectors/trust/registry-asked-v1.json"
    ).read_text()
)["vectors"]


def _asked_of_a_server():
    """The shared cases of an address whose domain is not the reader's own."""
    for case in VECTORS:
        reader, address = case["reader"], case["sender"]["address"]
        if not address or not reader["registry"] or reader["address"]:
            continue
        domain = address.split("/", 1)[0].rstrip(".").lower()
        if domain != reader["team"].split(":", 1)[1]:
            yield pytest.param(domain, case, id=case["name"])


@pytest.mark.asyncio
@pytest.mark.parametrize("domain,case", _asked_of_a_server())
async def test_the_domains_record_says_which_registry_is_asked(zone, domain, case):
    zone.domains = case["dns"]
    async with _client(case["reader"]["registry"]) as client:
        if case["asked"] is not None:
            assert await client.registry_audience(domain) == case["asked"]
        else:
            with pytest.raises(RegistryError) as refused:
                await client.registry_audience(domain)
            failed = any(said["answer"] == "fails" for said in case["dns"].values())
            assert refused.value.status_code == (503 if failed else 502)
    assert zone.asked == list(case["dns"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "own",
    ["https://api.awdid.org", "https://registry.example", "http://localhost:8110"],
)
async def test_the_rule_is_the_same_whatever_the_servers_own_registry(zone, own):
    zone.domains = {
        "named.example": names("https://other.example"),
        "ours.example": names("https://api.awdid.org"),
        "silent.example": names(None),
    }
    async with _client(own) as client:
        for domain, asked in {
            "named.example": "https://other.example",
            "ours.example": "https://api.awdid.org",
            "silent.example": own,
            "absent.example": own,
        }.items():
            assert await client.registry_audience(domain) == asked


@pytest.mark.asyncio
async def test_a_record_may_name_our_own_registry_in_any_form_we_run_it(zone):
    own = "http://awid:8010"
    zone.domains = {"ours.example": names(own + "/"), "no.example": names("http://b:1")}
    async with _client(own) as client:
        assert await client.registry_audience("ours.example") == own
        # Another registry has to be public and https still.
        with pytest.raises(RegistryError) as refused:
            await client.registry_audience("no.example")
    assert refused.value.status_code == 502


@pytest.mark.asyncio
async def test_a_closed_world_is_said_and_then_nothing_is_looked_up(zone):
    zone.domains = {
        "named.example": names("https://other.example"),
        "failing.example": FAILS,
    }
    async with _client(
        "https://registry.example", discovery=RegistryDiscovery.OWN
    ) as client:
        for domain in zone.domains:
            assert await client.registry_audience(domain) == "https://registry.example"
    assert zone.asked == []


@pytest.mark.asyncio
async def test_a_transport_that_is_handed_in_does_not_close_the_world(zone):
    zone.domains = {"named.example": names("https://other.example")}
    transport = httpx.MockTransport(lambda _: httpx.Response(500))
    async with _client("https://registry.example", transport=transport) as client:
        assert await client.registry_audience("named.example") == (
            "https://other.example"
        )


@pytest.mark.asyncio
async def test_a_domain_is_looked_up_once_a_minute_for_every_process(zone):
    zone.domains = {"named.com": names("https://other.example"), "failing.com": FAILS}
    own = f"https://own-{uuid4().hex}.example"
    async with Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis:
        first, second = (CachedRegistryClient(own, redis) for _ in range(2))
        async with aclosing(first), aclosing(second):
            for client in (first, second, first):
                assert await client.registry_audience("Named.com.") == (
                    "https://other.example"
                )
                assert await client.registry_audience("absent.com") == own
            assert sorted(zone.asked) == ["absent.com", "named.com"]
            [key] = [k async for k in redis.scan_iter(f"*{own}:named.com")]
            assert 0 < await redis.ttl(key) <= 60
            # The minute is over, and the domain has moved.
            await redis.delete(key)
            zone.domains["named.com"] = names("https://moved.example")
            assert await second.registry_audience("named.com") == (
                "https://moved.example"
            )
            # Nothing is kept of a look-up that failed.
            with pytest.raises(RegistryError):
                await first.registry_audience("failing.com")
            zone.domains["failing.com"] = names("https://back.example")
            assert await first.registry_audience("failing.com") == (
                "https://back.example"
            )


@pytest.mark.asyncio
@pytest.mark.parametrize("domain", ["...", "", "10.0.0.1", "a b.com"])
async def test_what_is_no_domain_is_refused_for_good_and_not_looked_up(zone, domain):
    async with _client("https://own.example") as client:
        with pytest.raises(RegistryError) as refused:
            await client.registry_audience(domain)
    assert refused.value.status_code == 400
    assert zone.asked == []


class _client:
    def __init__(self, registry_url, **options):
        self.client = RegistryClient(registry_url=registry_url, **options)

    async def __aenter__(self):
        return self.client

    async def __aexit__(self, *_):
        await self.client.aclose()
