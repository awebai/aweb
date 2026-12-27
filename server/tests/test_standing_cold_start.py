"""A server that has just started serves its first standing-checked request.

docs/aweb-sot.md, "Local membership evidence for standing" (261-275): a cold
consumer establishes its admission floor from a verified unexpired statement
and fetches the signed suffix after it through a fresh head; it refuses only
while the floor or the suffix is unverified. Observed on an own-servers run
(aweb-adyx.43.4): a member who joined and sent at once met 503
standing_unavailable twice, "registry key is not known yet" and then "feed
prefix is not complete", because the server learned the registry key on the
first request and read the suffix only on a later poll.

The stack is the real registry and the real aweb app on host Postgres
(cross_issuer_stack), with the server's home registry the team's. The feeds
are built as the server builds them; only the clock is the stack's settable
one, since this host's kernel clock is not qualified.
"""

from __future__ import annotations

import asyncio
import logging
import time

import httpx
import pytest
import pytest_asyncio

from awid.member_standing import RegistryFeedReader
from aweb.standing_admission import StandingFeeds, build_standing_feeds
from cross_issuer_stack import TEAM_ORIGIN, cross_issuer_stack
from test_cross_issuer_standing_http import redis_url as redis_url

__all__ = ["redis_url"]


@pytest_asyncio.fixture
async def stack(shared_test_pool, redis_url, monkeypatch):
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://unused/test")
    monkeypatch.setenv(
        "AWID_SERVICE_TOKEN", "cross-issuer-tests-disposable-service-token"
    )
    async with cross_issuer_stack(shared_test_pool, redis_url, home=TEAM_ORIGIN) as env:
        yield env


class _Reads(httpx.AsyncBaseTransport):
    """The home registry's own answers, each request path recorded."""

    def __init__(self, inner: httpx.AsyncBaseTransport, log=None) -> None:
        self.inner = inner
        self.paths: list[str] = []
        self.key_read = asyncio.Event()
        self.range_read = asyncio.Event()
        self._log = log

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        response = await self.inner.handle_async_request(request)
        if request.url.path == "/v1/registry/signing-key":
            self.key_read.set()
        if request.url.path == "/v1/revocation-feed":
            self.range_read.set()
        if self._log is not None:
            self._log(
                f"registry read {request.url.path}"
                f"{'?' + request.url.query.decode() if request.url.query else ''}"
                f" -> {response.status_code}"
            )
        return response


def _recorded(stack, log=None) -> _Reads:
    reads = _Reads(stack.routed.by_origin[TEAM_ORIGIN], log)
    stack.routed.by_origin[TEAM_ORIGIN] = reads
    return reads


def _feeds(stack) -> StandingFeeds:
    """build_standing_feeds' followers, on the stack's qualified clock."""
    return StandingFeeds(
        clock=stack.clock.interval,
        reader_for=lambda issuer: RegistryFeedReader(stack.registry_client, issuer),
        home=TEAM_ORIGIN,
    )


@pytest.mark.asyncio
async def test_the_first_standing_checked_request_on_a_cold_server_is_served(stack):
    feeds = _feeds(stack)
    stack.app.state.standing_feeds = feeds
    try:
        member = await stack.local_member("cora")
        connected = await stack.connect(member)
        assert connected.status_code == 200, connected.text
        team = await stack.team_statement(member)

        response = await stack.get_team(member, [team])

        assert response.status_code == 200, response.text
    finally:
        await feeds.aclose()


@pytest.mark.asyncio
async def test_the_first_standing_checked_request_right_after_start_is_served(stack):
    feeds = _feeds(stack)
    stack.app.state.standing_feeds = feeds
    try:
        member = await stack.local_member("cora")
        connected = await stack.connect(member)
        assert connected.status_code == 200, connected.text
        team = await stack.team_statement(member)
        # The server starts its home follower; the request arrives while
        # that follower's first sync, which has no floor yet, may be running.
        feeds.start()

        response = await stack.get_team(member, [team])

        assert response.status_code == 200, response.text
    finally:
        await feeds.aclose()


@pytest.mark.asyncio
async def test_with_standing_on_the_home_follower_reads_its_key_at_build(stack):
    reads = _recorded(stack)
    feeds = build_standing_feeds(stack.registry_client)
    try:
        await asyncio.wait_for(reads.key_read.wait(), timeout=5)
    finally:
        await feeds.aclose()
    assert reads.paths[0] == "/v1/registry/signing-key"


@pytest.mark.asyncio
async def test_with_standing_off_no_follower_starts(stack, monkeypatch):
    monkeypatch.delenv("AWEB_MEMBER_STANDING")
    reads = _recorded(stack)
    before = asyncio.all_tasks()
    feeds = build_standing_feeds(stack.registry_client)
    try:
        assert asyncio.all_tasks() == before
    finally:
        await feeds.aclose()
    assert reads.paths == []


@pytest.mark.asyncio
async def test_replay_a_join_then_send_logs_each_step_of_the_cold_window(stack, caplog):
    """The own-servers sequence, replayed: start, join, send until served.

    Logs, against one monotonic origin, the server's first key read and its
    result, the admission floor, each range outcome, the first complete head
    and each attempted admission, beside every registry read and every
    answer. No attempt waits on time: a refused send is retried once the
    follower next reads the registry, or at once. Run with
    ``-o log_cli=true --log-cli-level=INFO`` to read the timeline.
    """
    origin = time.monotonic()
    timeline = logging.getLogger("standing.replay")

    def log(event: str) -> None:
        timeline.info("+%.3fs %s", time.monotonic() - origin, event)

    caplog.set_level(logging.DEBUG, logger="awid.member_standing")
    caplog.set_level(logging.DEBUG, logger="aweb.standing_admission")
    caplog.set_level(logging.INFO, logger="standing.replay")
    reads = _recorded(stack, log)
    feeds = _feeds(stack)
    stack.app.state.standing_feeds = feeds
    try:
        log("server start: followers started")
        feeds.start()
        member = await stack.local_member("cora")
        connected = await stack.connect(member)
        log(f"join: connect -> {connected.status_code}")
        team = await stack.team_statement(member)
        log(f"team statement fetched, cut {team['cut']}")
        answers = []
        for attempt in range(1, 4):
            reads.range_read.clear()
            response = await stack.get_team(member, [team])
            answers.append(response.status_code)
            log(f"send {attempt} -> {response.status_code} {response.text[:160]}")
            if response.status_code == 200:
                break
            try:
                await asyncio.wait_for(reads.range_read.wait(), timeout=10)
            except TimeoutError:
                log("no range read within 10 s of the refusal")
    finally:
        await feeds.aclose()
    assert answers == [200]
