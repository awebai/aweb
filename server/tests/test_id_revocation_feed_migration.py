"""A registry upgraded past ID revocation reaching the feed: earlier revocations.

A registry that revoked an ID before revocation appended handles to its feed
left the descendants' handles live. /full checks the ID's current chain, so
it signs no member statement under such an ancestor either
(docs/awid-sot.md:1470-1477).
"""

from __future__ import annotations

import pytest

from test_cross_issuer_standing_http import redis_url  # noqa: F401
from test_id_revocation_reaches_feed import (
    ALICE,
    _full_standing,
    _human_with_agent,
    stack,
)

__all__ = ["redis_url", "stack"]


@pytest.mark.asyncio
async def test_no_member_statement_is_signed_under_an_ancestor_revoked_before_the_upgrade(
    stack,
):
    member = await _human_with_agent(stack)
    assert await _full_standing(stack, member) is not None

    # The descendant's handle was never ended by that registry.
    # unreachable-state: an ancestor revoked before ID revocation appended to the feed
    await stack.id_registry.db.execute(
        "UPDATE {{tables.id_identities}} "
        "SET revoked_at = now(), effective_from = now(), revoked_by = 'root' "
        "WHERE id = $1",
        ALICE["did_aw"],
    )

    assert await _full_standing(stack, member) is None
