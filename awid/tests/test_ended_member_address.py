"""A certificate whose member's ID has ended does not hold its address."""

from __future__ import annotations

import base64
import json
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from id_tree_support import (
    DOMAIN,
    ORIGIN,
    Tree,
    certificate_id,
    did_aw,
    did_key,
    seed,
)

from awid.registry import RegistryClient, RegistryError
from awid.signing import canonical_json_bytes, sign_message

NAME = "alice"
TEAM = "crew"


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    await tree.did("alice")
    await tree.enroll("alice")
    return tree


@pytest_asyncio.fixture
async def registry(tree):
    """alice's address, and her membership of a team whose key is another's."""
    client = RegistryClient(ORIGIN, transport=httpx.ASGITransport(app=tree.client.app))
    await client.register_address(DOMAIN, NAME, did_aw("alice"), seed("root"))
    await client.register_team(
        domain=DOMAIN,
        name=TEAM,
        display_name=TEAM,
        team_did_key=did_key("coordinator"),
        visibility="private",
        namespace_controller_signing_key=seed("root"),
    )
    await _admit(client, "alice")
    yield client
    await client.aclose()


async def _admit(registry, member, *, address=f"{DOMAIN}/{NAME}"):
    fields = {
        "version": 1,
        "certificate_id": str(uuid4()),
        "team_id": f"{TEAM}:{DOMAIN}",
        "team_did_key": did_key("coordinator"),
        "member_did_key": did_key(member),
        "member_did_aw": did_aw(member),
        "member_address": address,
        "alias": member,
        "identity_scope": "global",
        "issued_at": "2026-10-26T00:00:00Z",
    }
    fields["signature"] = sign_message(
        seed("coordinator"), canonical_json_bytes(fields)
    )
    await registry.register_team_certificate(
        DOMAIN,
        TEAM,
        team_controller_signing_key=seed("coordinator"),
        certificate_id=fields["certificate_id"],
        member_did_key=fields["member_did_key"],
        member_did_aw=fields["member_did_aw"],
        member_address=address,
        alias=member,
        identity_scope="global",
        certificate=base64.b64encode(json.dumps(fields).encode()).decode(),
    )


async def _end(tree, name):
    revoked = await tree.revoke("root", name, expected_head=certificate_id(name))
    assert revoked.status_code == 200, revoked.text


@pytest.mark.asyncio
async def test_a_living_members_certificate_holds_its_address(registry):
    with pytest.raises(RegistryError) as refused:
        await registry.delete_address(DOMAIN, NAME, seed("root"))

    assert refused.value.status_code == 409
    assert "Address has active certificates" in str(refused.value.detail)


@pytest.mark.asyncio
async def test_an_ended_members_address_goes_to_a_successor(tree, registry):
    """Without the team's key: its certificate is still there, and holds nothing."""
    await _end(tree, "alice")

    await registry.delete_address(DOMAIN, NAME, seed("root"))
    await tree.did("other_human")
    await registry.register_address(DOMAIN, NAME, did_aw("other_human"), seed("root"))
    await _admit(registry, "other_human")

    (address,) = await registry.list_did_addresses(did_aw("other_human"))
    assert (address.domain, address.name) == (DOMAIN, NAME)
    with pytest.raises(RegistryError) as refused:
        await registry.delete_address(DOMAIN, NAME, seed("root"))
    assert refused.value.status_code == 409
