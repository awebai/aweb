"""A statement one cut ahead of a warm view is admitted once the view catches up.

docs/aweb-sot.md, "Local membership evidence for standing": replay the signed
missing ranges through a fresh complete head before accepting new ordinary
effects, and refuse while the suffix is unverified. Observed on an own-servers
walk (aweb-adyx.43.1): right after a registry write the member's fresh
statement carried a cut newer than the server's applied feed, and the warm
view refused it (AHEAD, 503 standing_unavailable) until its next poll, though
the registry already served that suffix. A cold view already reads the suffix
on demand (test_standing_cold_start.py); a warm one now does the same, within
the same bound, and refuses only what is still unverified after it.

The stack is the real registry and the real aweb app on host Postgres
(cross_issuer_stack). The followers are not started, so no background poll
moves the view: only the request's own catch-up can.
"""

from __future__ import annotations

import httpx
import pytest

from test_standing_cold_start import _feeds, stack as stack  # noqa: F401
from cross_issuer_stack import TEAM_ORIGIN
from test_cross_issuer_standing_http import redis_url as redis_url

__all__ = ["redis_url", "stack"]


class _Unreachable(httpx.AsyncBaseTransport):
    """The home registry, unreachable for the feed's reads."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/revocation-feed":
            raise httpx.ConnectError("registry unreachable", request=request)
        return await self.inner.handle_async_request(request)


async def _warm_then_advance(stack):
    """A warm view at the registry's head, then one registry write past it."""
    feeds = _feeds(stack)
    stack.app.state.standing_feeds = feeds
    cora = await stack.local_member("cora")
    dan = await stack.local_member("dan")
    for member in (cora, dan):
        connected = await stack.connect(member)
        assert connected.status_code == 200, connected.text
    first = await stack.get_team(cora, [await stack.team_statement(cora)])
    assert first.status_code == 200, first.text
    follower = feeds.follower(TEAM_ORIGIN)
    assert follower is not None and not follower.cold()
    applied = follower.view.resume_after()
    await stack.revoke_team_certificate(dan)
    fresh = await stack.team_statement(cora)
    assert int(fresh["cut"]) > applied, (fresh["cut"], applied)
    return feeds, cora, fresh


@pytest.mark.asyncio
async def test_a_statement_ahead_of_a_warm_view_is_served_after_catching_up(stack):
    feeds, cora, fresh = await _warm_then_advance(stack)
    try:
        response = await stack.get_team(cora, [fresh])
        assert response.status_code == 200, response.text
        assert feeds.follower(TEAM_ORIGIN).view.resume_after() >= int(fresh["cut"])
    finally:
        await feeds.aclose()


@pytest.mark.asyncio
async def test_a_statement_still_ahead_after_a_failed_catch_up_stays_unavailable(stack):
    feeds, cora, fresh = await _warm_then_advance(stack)
    stack.routed.by_origin[TEAM_ORIGIN] = _Unreachable(
        stack.routed.by_origin[TEAM_ORIGIN]
    )
    try:
        response = await stack.get_team(cora, [fresh])
        assert response.status_code == 503, response.text
        assert response.json()["detail"]["code"] == "standing_unavailable"
        assert response.headers.get("retry-after") == "5"
    finally:
        await feeds.aclose()
