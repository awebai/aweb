"""A hosted child's team-key act verifies through its parent's delegation.

A hosted namespace has no ``_awid`` record of its own: the inherited record
names the parent's controller, and the registry that record selects holds the
child's parent-authorized namespace record (docs/id-certificates.md §2). The
act check accepts the child's controller only through that delegation
witness, bound to the inherited TXT (docs/trust-model.md, Named residuals).

Everything runs through real DNS over UDP, the real AWID routes, PostgreSQL
and Redis.
"""

from __future__ import annotations

import httpx
import pytest

from awid.external_authority import SystemTXTOutcomeResolver
from awid.registry import RegistryClient
from datetime import timedelta

from awid.team_key_acts import (
    MemoryTeamKeyPins,
    TeamKeyActError,
    TeamKeyPin,
    TeamKeyUnverified,
    pinned_team_key,
    verify_team_key_act,
    verify_team_key_change,
)
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from conftest import build_signed_headers
from id_tree_support import ORIGIN, did_key, seed
from test_namespace_recovery_delegations import (  # noqa: F401
    DOMAIN,
    PARENT,
    delegation_world,
    ok,
    register_child,
)

SAME_KEY_DOMAIN = "same.example.com"


async def _team_with_rotated_key(world, *, domain=DOMAIN, controller="root"):
    """Create ``base`` under ``domain`` and rotate its key, both signed by
    ``controller``; return the served act and the new key."""
    for operation, path, claims in [
        (
            "create_team",
            f"/v1/namespaces/{domain}/teams",
            {"name": "base", "team_did_key": did_key("bob")},
        ),
        (
            "rotate_team_key",
            f"/v1/namespaces/{domain}/teams/base/rotate",
            {
                "expected_team_did_key": did_key("bob"),
                "new_team_did_key": did_key("bob_agent"),
            },
        ),
    ]:
        signed = {"name": "base", **claims}
        headers = build_signed_headers(
            seed(controller),
            did_key(controller),
            domain=domain,
            operation=operation,
            **signed,
        )
        body = claims if operation == "rotate_team_key" else signed
        ok(await world.tree.client.post(path, json=body, headers=headers))
    served = await world.tree.client.get(f"/v1/namespaces/{domain}/teams/base/key-act")
    ok(served)
    return served.json(), did_key("bob_agent")


def _registry(world):
    return RegistryClient(
        registry_url=ORIGIN,
        transport=httpx.ASGITransport(app=world.tree.client.app),
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )


async def _change(record, team_key, *, fetch_namespace, domain=DOMAIN):
    return await verify_team_key_change(
        record,
        domain=domain,
        name="base",
        team_did_key=team_key,
        pinned_at=None,
        resolver=SystemTXTOutcomeResolver(),
        fetch_namespace=fetch_namespace,
    )


@pytest.mark.asyncio
async def test_hosted_child_act_verifies_through_the_parent_delegation(
    delegation_world,
):
    world = delegation_world
    record, team_key = await _team_with_rotated_key(world)
    registry = _registry(world)
    try:
        act = await _change(
            record, team_key, fetch_namespace=lambda: registry.get_namespace(DOMAIN)
        )
    finally:
        await registry.aclose()
    assert act.signer_did_key == did_key("root") != did_key("depth1")


@pytest.mark.asyncio
async def test_hosted_child_act_without_the_child_record_is_refused(
    delegation_world,
):
    world = delegation_world
    record, team_key = await _team_with_rotated_key(world)

    async def absent():
        return None

    with pytest.raises(TeamKeyActError) as refused:
        await _change(record, team_key, fetch_namespace=absent)
    assert refused.value.reason == "controller_unavailable"


@pytest.mark.asyncio
async def test_delegation_from_a_parent_key_dns_no_longer_names_is_refused(
    delegation_world,
):
    world = delegation_world
    record, team_key = await _team_with_rotated_key(world)
    world.dns.records[PARENT] = "other_human"
    registry = _registry(world)
    try:
        with pytest.raises(TeamKeyActError) as refused:
            await _change(
                record,
                team_key,
                fetch_namespace=lambda: registry.get_namespace(DOMAIN),
            )
    finally:
        await registry.aclose()
    assert refused.value.reason == "controller_unavailable"


@pytest.mark.asyncio
async def test_an_exact_child_record_wins_over_the_delegation(delegation_world):
    world = delegation_world
    record, team_key = await _team_with_rotated_key(world)
    world.dns.records[DOMAIN] = "other_human"
    registry = _registry(world)
    try:
        with pytest.raises(TeamKeyActError) as refused:
            await _change(
                record,
                team_key,
                fetch_namespace=lambda: registry.get_namespace(DOMAIN),
            )
    finally:
        await registry.aclose()
    assert refused.value.reason == "signer_not_controller"


@pytest.mark.asyncio
async def test_a_child_registered_with_its_parents_key_still_verifies(
    delegation_world,
):
    world = delegation_world
    ok(await register_child(world, domain=SAME_KEY_DOMAIN, child="depth1"))
    record, team_key = await _team_with_rotated_key(
        world, domain=SAME_KEY_DOMAIN, controller="depth1"
    )
    registry = _registry(world)
    try:
        act = await _change(
            record,
            team_key,
            domain=SAME_KEY_DOMAIN,
            fetch_namespace=lambda: registry.get_namespace(SAME_KEY_DOMAIN),
        )
    finally:
        await registry.aclose()
    assert act.signer_did_key == did_key("depth1")


@pytest.mark.asyncio
@pytest.mark.parametrize("with_delegation", [True, False])
async def test_enforced_pin_moves_for_a_hosted_child_only_through_its_delegation(
    delegation_world, with_delegation
):
    world = delegation_world
    record, team_key = await _team_with_rotated_key(world)
    pins = MemoryTeamKeyPins()
    team_id = f"base:{DOMAIN}"
    # Admitted at the original key just before the act was signed.
    signed_at = verify_team_key_act(
        record, domain=DOMAIN, name="base", team_did_key=team_key
    ).signed_at
    assert await pins.move(
        team_id,
        expected=await pins.first_sight(team_id, did_key("bob")),
        new=TeamKeyPin(
            did_key("bob"), None, admitted_at=signed_at - timedelta(seconds=1)
        ),
    )
    registry = _registry(world)

    async def act():
        return record

    try:
        pinned = pinned_team_key(
            team_id,
            team_key,
            pins=pins,
            fetch_act=act,
            fetch_namespace=(
                (lambda: registry.get_namespace(DOMAIN)) if with_delegation else None
            ),
            resolver=SystemTXTOutcomeResolver(),
            enforce=True,
        )
        if with_delegation:
            assert await pinned == team_key
            assert (await pins.pin(team_id)).team_did_key == team_key
        else:
            with pytest.raises(TeamKeyUnverified) as refused:
                await pinned
            assert refused.value.reason == "signer_not_controller"
            assert (await pins.pin(team_id)).team_did_key == did_key("bob")
    finally:
        await registry.aclose()
