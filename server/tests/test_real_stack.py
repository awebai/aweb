"""The real AWID + real aweb composition: discovery reaches this server's real routes."""

from __future__ import annotations

from contextlib import aclosing

import httpx
import pytest
from awid.registry import RegistryClient

from aweb_naapp.runtime.team_server import TeamServerUnavailable
from tests.real_stack import REGISTRY_URL
from tests.test_certificate_generation import _registered_team

TEAM = "ops:stack.example"


@pytest.mark.asyncio
async def test_real_stack_registry_opens_one_small_pool(real_stack):
    db = real_stack.awid_db
    stats = await db.get_pool_stats()
    clients = await db.fetch_value(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND backend_type = 'client backend'"
    )
    assert clients == stats["size"]
    assert (stats["min_size"], stats["max_size"]) == (2, 5)


@pytest.mark.asyncio
async def test_team_fixture_registers_a_live_namespace(real_stack):
    await real_stack.add_team(TEAM)
    name, domain = TEAM.split(":", 1)
    client = RegistryClient(REGISTRY_URL, transport=real_stack.awid)
    try:
        namespace = await client.get_namespace(domain)
        assert namespace is not None
        assert namespace.verification_status == "verified"
        assert (await client.get_team(domain, name)).team_id == TEAM
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_a_team_discovers_this_server_and_reaches_its_routes(real_stack):
    team_key = await real_stack.add_team(TEAM)
    await real_stack.publish_server(TEAM, team_key)

    server = await real_stack.directory().resolve(TEAM)
    assert (server.server_url, server.audience) == (
        real_stack.aweb_url,
        real_stack.aweb_url,
    )

    async with httpx.AsyncClient(transport=real_stack.aweb) as client:
        response = await client.get(f"{server.server_url}/v1/hooks/producer-keys")
    assert response.status_code == 200, response.text
    assert set(response.json()) == {"keys", "as_of", "max_age_seconds"}


@pytest.mark.asyncio
async def test_an_unpublished_team_has_no_server(real_stack):
    await real_stack.add_team(TEAM)
    with pytest.raises(TeamServerUnavailable) as caught:
        await real_stack.directory().resolve(TEAM)
    assert caught.value.code == "team_server_unpublished"


@pytest.mark.asyncio
async def test_the_released_app_library_reads_a_members_certificate_at_this_registry(
    real_stack,
):
    """Every call to an app reads the status of its caller's certificate, with
    the library that the app was released with (docs/awid-sot.md, the
    certificate's status): the one from PyPI that this server locks. A field
    more in that answer makes it refuse everybody. Whoever moves the lock to a
    newer one asks whether apps still run with the old one, which this test then
    no longer reads."""
    sdk, team_key, _, certificate, header = await _registered_team(real_stack)
    team, certificate_id = "generation:local", certificate["certificate_id"]
    async with aclosing(sdk):
        await sdk.register_team_certificate(
            "local",
            "generation",
            team_controller_signing_key=team_key,
            certificate_id=certificate_id,
            member_did_key=certificate["member_did_key"],
            member_did_aw=None,
            member_address=None,
            alias="worker",
            identity_scope="local",
            certificate=header,
        )
        facts = await real_stack.team_cache().get(team, certificate_id)
        assert facts.published_certificate_ids == {certificate_id}
        assert facts.revoked_certificate_ids == set()

        await sdk.revoke_team_certificate(
            "local",
            "generation",
            team_controller_signing_key=team_key,
            certificate_id=certificate_id,
        )
        facts = await real_stack.team_cache().get(team, certificate_id)
        assert facts.revoked_certificate_ids == {certificate_id}
