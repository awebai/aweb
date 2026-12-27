"""After an ID revocation, admitting the member again is the team controller's act.

A revocation ends the standing that exists. The registry does not refuse a team
certificate registered afterwards for the revoked did:aw: that certificate gets
a new handle, live at the registry, and the feed still lists only the ended
one. What keeps the revoked ID out is the verifier, which checks the member
ID's status and never relies on the certificate's own (docs/id-certificates.md,
"Revocation authority and cascade"; aweb-adyx.51). This is the case as it is,
so nobody mistakes it for a hole.
"""

from __future__ import annotations

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key

from test_id_revocation_reaches_feed import stack
from test_id_revocation_reaches_key_only_members import _registered_id, _revoke
from test_id_revocation_reaches_same_registry_team import (
    _admitted,
    _team_at_the_id_registry,
    _team_standing,
)
from test_cross_issuer_standing_http import redis_url  # noqa: F401

__all__ = ["redis_url", "stack"]


async def _feed_handles(stack) -> list[str]:
    response = await stack.id_http.get("/v1/revocation-feed?after=0")
    assert response.status_code == 200, response.text
    return response.json()["handles"]


@pytest.mark.asyncio
async def test_a_certificate_registered_after_the_revocation_is_live_and_the_verifier_refuses_it(
    stack,
):
    stack = await _team_at_the_id_registry(stack)
    seed = bytes(SigningKey.generate())
    did_aw = await _registered_id(stack, seed)
    did_key = did_from_public_key(bytes(SigningKey(seed).verify_key))
    first = await stack._team_certificate(
        seed, did_key, "before", did_aw=did_aw, address=""
    )
    ended = (await _admitted(stack, first))[0]["handle"]
    await _revoke(stack, did_aw)
    assert await _team_standing(stack, first) is None
    assert ended in await _feed_handles(stack)

    again = await stack._team_certificate(
        seed, did_key, "again", did_aw=did_aw, address=""
    )

    # The registry admits it: a new, live handle the feed does not list.
    standing = await _team_standing(stack, again)
    assert standing is not None
    assert standing["handle"] != ended
    assert standing["handle"] not in await _feed_handles(stack)
    # The verifier checks the member ID, which is revoked, and refuses it.
    await stack.sync()
    refused = await stack.get_team(again, [standing])
    assert refused.status_code == 403, refused.text
