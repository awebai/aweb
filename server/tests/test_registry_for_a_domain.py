"""Which registry a server reads a domain at, for each thing that it reads there.

Two servers, each on a registry of its own, with real DNS between them; every
case runs from either side. The rule is docs/aweb-sot.md, "Which registry
answers". The other side's domain also has a team on this server, which is what
once made this server ask its own registry about it.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import pytest_asyncio
from chat_pair_support import _connected_team, _send
from chat_pair_support import route_pair as route_pair
from request_signing import team_auth

from aweb.application_state import application_registry_client


@pytest_asyncio.fixture(params=["alpha-reads-beta", "beta-reads-alpha"])
async def sides(request, route_pair):
    here, there = route_pair.source, route_pair.target
    if request.param == "beta-reads-alpha":
        here, there = there, here
    await _connected_team(here.db, there.team_id, there.team_did)
    await there.registry_client.set_team_visibility(
        there.domain, there.team_id.split(":")[0], "public", there.team_sk
    )
    here.registry_calls.clear()
    there.registry_calls.clear()
    return SimpleNamespace(
        here=here,
        there=there,
        dns=route_pair.dns,
        record=(f"_awid.{there.domain}", "TXT"),
    )


async def _message(sides):
    response, _ = await _send(sides.here.global_actor, sides.there.global_actor, "mail")
    return response


async def _contact(sides):
    actor = sides.here.global_actor
    return await actor.node.client.post(
        "/v1/contacts",
        content=json.dumps(
            {"contact_address": sides.there.global_actor.address}
        ).encode(),
        auth=team_auth(
            actor.sk, actor.did, actor.node.team_id, actor.encoded_certificate
        ),
        headers={"Content-Type": "application/json"},
    )


async def _connect(sides):
    """A member of the other side's team comes to this server."""
    actor = sides.there.global_actor
    return await sides.here.client.post(
        "/v1/connect",
        content=b"{}",
        auth=team_auth(
            actor.sk, actor.did, actor.node.team_id, actor.encoded_certificate
        ),
        headers={"Content-Type": "application/json"},
    )


READS = [_message, _contact, _connect]


def _asked_about(node, domain):
    return [path for _, path in node.registry_calls if domain in path]


@pytest.mark.asyncio
@pytest.mark.parametrize("read", READS)
async def test_the_registry_that_the_record_names_is_asked_and_ours_is_not(sides, read):
    response = await read(sides)
    assert response.status_code == 200, response.text
    assert _asked_about(sides.there, sides.there.domain)
    assert not _asked_about(sides.here, sides.there.domain)


@pytest.mark.asyncio
@pytest.mark.parametrize("read", READS)
@pytest.mark.parametrize("says", ["none", "names-none"])
async def test_ours_is_asked_where_the_domain_names_none(sides, read, says):
    record = sides.dns.records.pop(sides.record)
    if says == "names-none":
        sides.dns.records[sides.record] = [
            text.split(";registry=")[0] + '"' for text in record
        ]
    response = await read(sides)
    # Ours does not have the domain, and no other is asked in its place.
    assert 400 <= response.status_code < 500, response.text
    assert _asked_about(sides.here, sides.there.domain)
    assert not _asked_about(sides.there, sides.there.domain)


@pytest.mark.asyncio
@pytest.mark.parametrize("read", READS)
async def test_a_look_up_that_fails_asks_nobody_and_says_later(sides, read):
    def unanswered(_count):
        raise ConnectionError("the domain's name server is not there")

    sides.dns.records[sides.record] = unanswered
    response = await read(sides)
    assert response.status_code == 503, response.text
    assert not _asked_about(sides.here, sides.there.domain)
    assert not _asked_about(sides.there, sides.there.domain)


@pytest.mark.asyncio
async def test_a_domain_that_moved_is_read_where_it_is_now(sides):
    client = application_registry_client(sides.here.server.app.state)
    domain = sides.there.domain
    assert await client.registry_audience(domain) == sides.there.registry_origin
    [text] = sides.dns.records[sides.record]
    sides.dns.records[sides.record] = [
        text.replace(sides.there.registry_origin, sides.here.registry_origin)
    ]
    # Within the minute it is the old one still.
    assert await client.registry_audience(domain) == sides.there.registry_origin
    await client.redis_client.delete(client._registry_route_key("domain", domain))
    assert await client.registry_audience(domain) == sides.here.registry_origin
    sides.there.registry_calls.clear()
    response = await _message(sides)
    assert 400 <= response.status_code < 500, response.text
    assert not _asked_about(sides.there, domain)
