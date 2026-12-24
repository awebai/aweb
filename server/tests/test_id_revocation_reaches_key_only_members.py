"""Revoking an ID ends the key-only team certificates of its keys at the same registry.

A team certificate that names no member_did_aw still names a key. When that
key is, or was, a registered ID's key, revoking the ID is how a lost or stolen
key is ended, so the registry ends the standing of every live key-only team
certificate whose key is in the history of an ID the revocation affects, in
the same walk and transaction as the ID's own credentials (aweb-adyx.51;
docs/id-certificates.md, "Revocation authority and cascade"). A key-only
certificate of a key no affected ID ever held keeps its standing.
"""

from __future__ import annotations

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key

from cross_issuer_stack import ID_DOMAIN
from test_id_chain_request_auth import _fixture_signer, _signed_fixture_certificate
from test_id_revocation_reaches_feed import (
    AGENT,
    _code,
    _head,
    _human_with_agent,
    _revoke_inviter,
    stack,
)
from test_id_revocation_reaches_same_registry_team import (
    _admitted,
    _team_at_the_id_registry,
    _team_standing,
)
from test_cross_issuer_standing_http import redis_url  # noqa: F401

__all__ = ["redis_url", "stack"]


async def _key_only(stack, seed: bytes, alias: str):
    """A team certificate for the key of ``seed`` that names no did:aw."""
    did_key = did_from_public_key(bytes(SigningKey(seed).verify_key))
    return await stack._team_certificate(seed, did_key, alias, did_aw="", address="")


async def _registered_id(stack, seed: bytes) -> str:
    """A did:aw for the key of ``seed``, registered as an ID under the namespace."""
    key = SigningKey(seed)
    did_key = did_from_public_key(bytes(key.verify_key))
    did_aw = (await stack.id_client.register_did(did_key, seed)).did_aw
    certificate = _signed_fixture_certificate(
        "root-agent",
        domain=ID_DOMAIN,
        identity=did_aw,
        parent={"kind": "namespace", "id": ID_DOMAIN},
        issuer="root",
    )
    await stack.id_client.register_id_certificate(
        {"v": 1, "type": "aweb.id-chain", "certificates": [certificate]},
        signer=lambda payload: (did_key, key.sign(payload).signature),
        expected_head=None,
        invitation_id=None,
    )
    return did_aw


async def _revoke(stack, did_aw: str) -> None:
    await stack.id_client.revoke_id_certificate(
        ID_DOMAIN,
        did_aw,
        signer=_fixture_signer("root"),
        expected_head=await _head(stack, did_aw),
    )


async def _refused(stack, member, standing) -> None:
    response = await stack.get_team(member, standing)
    assert response.status_code == 403, response.text
    assert _code(response) == "standing_denied"
    assert await _team_standing(stack, member) is None


async def _admitted_still(stack, member, standing) -> None:
    response = await stack.get_team(member, standing)
    assert response.status_code == 200, response.text
    assert await _team_standing(stack, member) is not None


@pytest.mark.asyncio
async def test_a_key_only_membership_of_a_key_that_later_became_an_id_ends_with_the_id(
    stack,
):
    stack = await _team_at_the_id_registry(stack)
    seed = bytes(SigningKey.generate())
    member = await _key_only(stack, seed, "early")
    standing = await _admitted(stack, member)
    did_aw = await _registered_id(stack, seed)

    await _revoke(stack, did_aw)
    await stack.sync()

    await _refused(stack, member, standing)


@pytest.mark.asyncio
async def test_a_key_only_membership_of_a_rotated_out_key_ends_with_the_id(stack):
    stack = await _team_at_the_id_registry(stack)
    old = bytes(SigningKey.generate())
    did_aw = await _registered_id(stack, old)
    new = SigningKey.generate()
    await stack.id_client.rotate_key(
        did_aw, did_from_public_key(bytes(new.verify_key)), old, bytes(new)
    )
    member = await _key_only(stack, old, "old-key")
    standing = await _admitted(stack, member)

    await _revoke(stack, did_aw)
    await stack.sync()

    await _refused(stack, member, standing)


@pytest.mark.asyncio
async def test_revoking_a_parent_ends_the_key_only_membership_of_its_agents_key(stack):
    stack = await _team_at_the_id_registry(stack)
    await _human_with_agent(stack)
    member = await _key_only(stack, bytes.fromhex(AGENT["seed_hex"]), "agent-key")
    standing = await _admitted(stack, member)

    await _revoke_inviter(stack)
    await stack.sync()

    await _refused(stack, member, standing)


@pytest.mark.asyncio
async def test_a_key_only_membership_of_a_key_no_revoked_id_held_keeps_its_standing(
    stack,
):
    stack = await _team_at_the_id_registry(stack)
    other = await _key_only(stack, bytes(SigningKey.generate()), "other")
    standing = await _admitted(stack, other)
    did_aw = await _registered_id(stack, bytes(SigningKey.generate()))

    await _revoke(stack, did_aw)
    await stack.sync()

    await _admitted_still(stack, other, standing)
