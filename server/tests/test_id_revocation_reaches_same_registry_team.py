"""Revoking an ID ends its team memberships at the same registry.

docs/awid-sot.md:1470-1477: a credential's standing ends when any fact it
relies on ends, including revoking the identity or any ancestor in its
verified chain. The registry finds the affected credentials through indexed
bindings from the subject identity and its affected descendants. A team
certificate at the ID's own registry whose member_did_aw is an affected ID is
such a credential. Its service admits it on the team statement alone, so the
registry must end that certificate's standing and append its handle. The
affected set follows docs/id-certificates.md:656-662, as for the IDs
themselves.
"""

from __future__ import annotations

import dataclasses
from uuid import uuid4

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key

from cross_issuer_stack import ID_ORIGIN, _path_signed
from test_id_revocation_reaches_feed import (
    _before_invitee,
    _code,
    _human_with_agent,
    _inviter_invitee_and_agent,
    _revoke_inviter,
    stack,
)
from test_cross_issuer_standing_http import redis_url  # noqa: F401

__all__ = ["redis_url", "stack"]


async def _team_at_the_id_registry(stack):
    """The stack with its team at ID_ORIGIN, where its members' IDs are."""
    domain = f"team-{uuid4().hex[:12]}.test"
    team_id = f"crew:{domain}"
    key = SigningKey.generate()
    await stack.id_registry.add_team(
        team_id, did_from_public_key(bytes(key.verify_key))
    )
    return dataclasses.replace(
        stack,
        team_id=team_id,
        team_key=key,
        team_registry=stack.id_registry,
        team_client=stack.id_client,
        team_http=stack.id_http,
    )


async def _admitted(stack, member):
    """Connect on the team statement and complete one ordinary request."""
    team = await stack.team_statement(member)
    await stack.follow(ID_ORIGIN, team)
    connected = await stack.connect(member, standing=[team])
    assert connected.status_code == 200, connected.text
    team = await stack.team_statement(member)
    await stack.follow(ID_ORIGIN, team)
    admitted = await stack.get_team(member, [team])
    assert admitted.status_code == 200, admitted.text
    return [team]


async def _team_standing(stack, member):
    name, domain = stack.team_id.split(":", 1)
    path = f"/v1/namespaces/{domain}/teams/{name}/certificates/{member.certificate_id}"
    response = await stack.team_http.get(
        path, headers=_path_signed(member.seed, member.did_key, path)
    )
    assert response.status_code == 200, response.text
    return response.json().get("standing")


@pytest.mark.asyncio
async def test_revoking_a_parent_ends_its_agents_same_registry_membership(stack):
    stack = await _team_at_the_id_registry(stack)
    member = await _human_with_agent(stack)
    standing = await _admitted(stack, member)

    await _revoke_inviter(stack)
    await stack.sync()

    response = await stack.get_team(member, standing)
    assert response.status_code == 403, response.text
    assert _code(response) == "standing_denied"
    assert await _team_standing(stack, member) is None


@pytest.mark.asyncio
async def test_an_earlier_invitee_keeps_its_same_registry_membership_until_a_cutoff_passes_it(
    stack,
):
    stack = await _team_at_the_id_registry(stack)
    invitee, agent = await _inviter_invitee_and_agent(stack)
    standing = {
        member.alias: await _admitted(stack, member) for member in (invitee, agent)
    }

    # Revoked now, the inviter's earlier invitee and its agent keep standing.
    await _revoke_inviter(stack)
    await stack.sync()
    for member in (invitee, agent):
        response = await stack.get_team(member, standing[member.alias])
        assert response.status_code == 200, (member.alias, response.text)
        assert await _team_standing(stack, member) is not None, member.alias

    # The root moves the cutoff before the invitee's registration: both end.
    await _revoke_inviter(stack, await _before_invitee(stack))
    await stack.sync()
    for member in (invitee, agent):
        response = await stack.get_team(member, standing[member.alias])
        assert response.status_code == 403, (member.alias, response.text)
        assert _code(response) == "standing_denied"
        assert await _team_standing(stack, member) is None, member.alias


@pytest.mark.asyncio
async def test_a_membership_of_an_unaffected_id_keeps_its_standing(stack):
    stack = await _team_at_the_id_registry(stack)
    other = await stack.global_member("olga")
    standing = await _admitted(stack, other)
    await _human_with_agent(stack)

    await _revoke_inviter(stack)
    await stack.sync()

    response = await stack.get_team(other, standing)
    assert response.status_code == 200, response.text
