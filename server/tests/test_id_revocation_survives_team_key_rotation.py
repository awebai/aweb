"""A team-key rotation does not bring back the standing an ID revocation ended.

Revoking an ID ends the standing of the team certificates it affects and
leaves them unrevoked: the certificate stays, its standing ends
(docs/id-certificates.md, "Revocation authority and cascade"). Its status
still reads active, so a rotating controller may name it among the members it
keeps. The replacement the rotation registers carries the ending: the registry
signs no standing for it. A member whose standing was not ended keeps it
across the rotation (aweb-adyx.51).
"""

from __future__ import annotations

import dataclasses
from uuid import uuid4

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key

from test_id_revocation_reaches_feed import stack
from test_id_revocation_reaches_key_only_members import (
    _key_only,
    _registered_id,
    _revoke,
)
from test_id_revocation_reaches_same_registry_team import (
    _admitted,
    _team_at_the_id_registry,
    _team_standing,
)
from test_cross_issuer_standing_http import redis_url  # noqa: F401
from test_messages_http import _encode_certificate, _make_certificate
from controller_requests import rotate_team_key_at_registry

__all__ = ["redis_url", "stack"]


async def _rotate_keeping(stack, member):
    """Rotate the team key by its namespace controller, naming ``member``'s
    replacement under the new key among the kept members."""
    name, domain = stack.team_id.split(":", 1)
    controller = await stack.id_registry.ensure_namespace(domain=domain)
    old_did = did_from_public_key(bytes(stack.team_key.verify_key))
    new_key = SigningKey.generate()
    new_did = did_from_public_key(bytes(new_key.verify_key))
    certificate_id = f"rotated-{uuid4().hex}"
    fields = _make_certificate(
        bytes(new_key),
        new_did,
        member.did_key,
        team_id=stack.team_id,
        alias=member.alias,
        identity_scope="global" if member.did_aw else "local",
        member_did_aw=member.did_aw,
        member_address=member.address,
        certificate_id=certificate_id,
    )
    certificate = _encode_certificate(fields)
    response = await rotate_team_key_at_registry(
        stack.id_http,
        controller,
        origin=stack.id_registry.registry_url,
        domain=domain,
        name=name,
        expected=old_did,
        new=new_did,
        member_certificates=[
            {"old_certificate_id": member.certificate_id, "certificate": certificate}
        ],
    )
    assert response.status_code == 200, response.text
    rotated = dataclasses.replace(stack, team_key=new_key)
    kept = dataclasses.replace(
        member, certificate=certificate, certificate_id=certificate_id
    )
    return rotated, kept


async def _global_member(stack, alias: str):
    seed = bytes(SigningKey.generate())
    did_aw = await _registered_id(stack, seed)
    did_key = did_from_public_key(bytes(SigningKey(seed).verify_key))
    return await stack._team_certificate(
        seed, did_key, alias, did_aw=did_aw, address=""
    )


@pytest.mark.asyncio
async def test_a_rotation_keeps_a_key_only_certificate_the_revocation_ended_ended(
    stack,
):
    stack = await _team_at_the_id_registry(stack)
    seed = bytes(SigningKey.generate())
    did_aw = await _registered_id(stack, seed)
    member = await _key_only(stack, seed, "stolen")
    await _admitted(stack, member)
    await _revoke(stack, did_aw)
    assert await _team_standing(stack, member) is None

    stack, kept = await _rotate_keeping(stack, member)

    assert await _team_standing(stack, kept) is None


@pytest.mark.asyncio
async def test_a_rotation_keeps_an_id_certificate_the_revocation_ended_ended(stack):
    stack = await _team_at_the_id_registry(stack)
    member = await _global_member(stack, "revoked")
    await _admitted(stack, member)
    await _revoke(stack, member.did_aw)
    assert await _team_standing(stack, member) is None

    stack, kept = await _rotate_keeping(stack, member)

    assert await _team_standing(stack, kept) is None


@pytest.mark.asyncio
async def test_a_rotation_keeps_the_standing_of_a_member_no_revocation_ended(stack):
    stack = await _team_at_the_id_registry(stack)
    member = await _key_only(stack, bytes(SigningKey.generate()), "kept")
    await _admitted(stack, member)

    stack, kept = await _rotate_keeping(stack, member)

    assert await _team_standing(stack, kept) is not None
