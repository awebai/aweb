"""A server whose registry goes on from a database without its newest writes.

docs/self-hosting-guide.md, "Restoring the Registry's Database": a server with
AWEB_MEMBER_STANDING=true follows the registry's feed of ended standing by its
position. The registry is real, and what it goes on from is a real copy of its
database that lacks the last end.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from awid.member_standing import SYNC_ERRORS, RegistryFeedReader, StandingRefusal
from awid.ratelimit import MemoryFixedWindowRateLimiter
from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app as create_registry_app
from awid_service.testing import ServiceTransport
from cross_issuer_stack import TEAM_ORIGIN
from redis.asyncio import Redis
from registry_without_marks import WithoutMarks
from test_cross_issuer_standing_http import redis_url as redis_url
from test_revocation_index_http import _copy_registry
from test_standing_cold_start import _feeds, stack as stack

__all__ = ["redis_url", "stack"]

COPY = "xi_team_registry_copy"
# The step of docs/self-hosting-guide.md, "Restoring the Registry's Database".
MOVE_THE_FEED = """
WITH head AS (
  UPDATE {{tables.standing_feed_head}} SET position = position + 10000
  RETURNING position
)
INSERT INTO {{tables.standing_feed_entries}} (position, handle)
SELECT head.position - 10000 + n, uuid_send(gen_random_uuid())
FROM head, generate_series(1, 10000) AS n
"""


async def _move_the_feed(db, count):
    step = MOVE_THE_FEED.replace("10000", str(count))
    await db.execute(step)  # nonliteral-call: the guide's step, on the disposable copy


class _Lost:
    """The server at the feed's place 2, and its registry back at place 1."""

    def __init__(self, stack, feeds, copy_db, cora, eve, last):
        self.stack, self.feeds, self.copy_db = stack, feeds, copy_db
        self.cora, self.eve, self.last = cora, eve, last

    async def restart(self):
        await self.feeds.aclose()
        self.feeds = self.stack.app.state.standing_feeds = _feeds(self.stack)

    async def answer(self, member, statement=None):
        """The server's answer once what it had read is no longer fresh, and its
        regular poll of the feed has run."""
        self.stack.clock.advance(timedelta(seconds=40))
        follower = self.feeds.follower(TEAM_ORIGIN)
        try:
            await follower.catch_up()
        except SYNC_ERRORS:
            pass
        statement = statement or await self.stack.team_statement(member)
        response = await self.stack.get_team(member, [statement])
        code = None
        if response.status_code != 200:
            code = response.json()["detail"]["code"]
        return response.status_code, code


@pytest.fixture
def lost(stack, shared_test_pool, redis_url):
    @asynccontextmanager
    async def start(*, marks=True):
        seen_by_the_server = (lambda t: t) if marks else WithoutMarks
        old = stack.routed.by_origin[TEAM_ORIGIN]
        stack.routed.by_origin[TEAM_ORIGIN] = seen_by_the_server(old)
        feeds = stack.app.state.standing_feeds = _feeds(stack)
        members = [await stack.local_member(a) for a in ("cora", "dan", "eve", "fay")]
        for member in members:
            connected = await stack.connect(member)
            assert connected.status_code == 200, connected.text
        cora, dan, eve, fay = members
        await stack.revoke_team_certificate(fay)

        infra = AwidDatabaseInfra(schema=COPY)
        await infra.initialize(shared_pool=shared_test_pool, run_migrations=True)
        await _copy_registry(shared_test_pool, "xi_team_registry", COPY)
        async with Redis.from_url(redis_url, decode_responses=True) as redis:
            app = create_registry_app(
                db_infra=infra, redis=redis, rate_limiter=MemoryFixedWindowRateLimiter()
            )
            app.state.awid_public_origins = (TEAM_ORIGIN,)
            app.state.standing_signer = stack.team_registry.app.state.standing_signer
            app.state.id_tree_clock = stack.clock
            async with app.router.lifespan_context(app):
                # The server follows the feed since before what will be lost.
                first = await stack.team_statement(cora)
                assert first["cut"] == "1"
                assert (await stack.get_team(cora, [first])).status_code == 200
                dans = await stack.team_statement(dan)
                await stack.revoke_team_certificate(dan)
                last = await stack.team_statement(cora)
                assert last["cut"] == "2"
                served = await stack.get_team(cora, [last])
                assert served.status_code == 200, served.text
                # Every later request of the clients reaches the copy.
                transport = ServiceTransport(app)
                stack.routed.by_origin[TEAM_ORIGIN] = seen_by_the_server(transport)
                stack.team_http._transport = transport
                object.__setattr__(
                    stack.team_client._http_client, "_transport", transport
                )
                case = _Lost(stack, feeds, infra.get_manager("aweb"), cora, eve, last)
                case.dan, case.dans = dan, dans
                case.transport = transport
                try:
                    yield case
                finally:
                    await case.feeds.aclose()
                    stack.routed.by_origin[TEAM_ORIGIN] = old

    return start


@pytest.mark.asyncio
async def test_a_server_ahead_of_its_registry_goes_on(lost):
    async with lost() as case:
        # Its place is not in the registry's feed: it moves, and asks the holder
        # of a statement from before the loss for a new one.
        assert await case.answer(case.cora, case.last) == (401, "standing_invalid")
        assert await case.answer(case.cora) == (200, None)
        # What it had read of an end stays, though the registry lost it.
        assert await case.answer(case.dan, case.dans) == (403, "standing_denied")
        assert await case.answer(case.dan) == (403, "standing_denied")
        before = await case.stack.team_statement(case.eve)
        await case.stack.revoke_team_certificate(case.eve)
        assert await case.answer(case.eve, before) == (403, "standing_denied")
        assert await case.answer(case.cora) == (200, None)


@pytest.mark.asyncio
@pytest.mark.parametrize("restarted", [False, True])
async def test_an_end_at_a_repeated_position_is_heard(lost, restarted):
    async with lost() as case:
        before = await case.stack.team_statement(case.eve)
        await case.stack.revoke_team_certificate(case.eve)
        head = await case.copy_db.fetch_value(
            "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
        )
        assert head == case.feeds.follower(TEAM_ORIGIN).view.resume_after() == 2
        if restarted:
            await case.restart()
            # The first statement that it is shown is from before the loss.
            assert await case.answer(case.cora, case.last) == (200, None)
        assert await case.answer(case.eve, before) == (403, "standing_denied")
        assert await case.answer(case.cora) == (200, None)


@pytest.mark.asyncio
async def test_an_end_written_between_two_pages_of_the_move_is_heard(lost):
    async with lost() as case:
        await _move_the_feed(case.copy_db, 250)
        before = await case.stack.team_statement(case.eve)
        pages = []

        class BetweenPages(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                response = await case.transport.handle_async_request(request)
                if request.url.path == "/v1/revocation-feed":
                    await response.aread()
                    pages.append(response.json())
                    if len(pages) == 1:
                        await case.stack.revoke_team_certificate(case.eve)
                return response

        case.stack.routed.by_origin[TEAM_ORIGIN] = BetweenPages()
        assert await case.answer(case.eve, before) == (403, "standing_denied")
        assert pages[0]["observed_at"] is None and pages[0]["after"] == "0"
        assert await case.answer(case.cora) == (200, None)


@pytest.mark.asyncio
async def test_an_answer_to_another_question_moves_nothing(lost):
    async with lost() as case:
        view = case.feeds.follower(TEAM_ORIGIN).view
        reader = RegistryFeedReader(case.stack.registry_client, TEAM_ORIGIN)
        now = case.stack.clock.interval
        place = view.place()
        answers = [
            await reader.read_range(None, None),
            await reader.read_range(1, None),
            await reader.read_range(2, "0" * 8 + "-0000-4000-8000-" + "0" * 12),
        ]
        for answer in answers:
            with pytest.raises(StandingRefusal, match="another question"):
                view.apply(answer, now=now())
        assert view.place() == place
        # The answer to its own question moves it, and is no use a second time.
        moved = await reader.read_range(*place)
        view.apply(moved, now=now())
        there = view.place()
        assert there != place
        with pytest.raises(StandingRefusal, match="another question"):
            view.apply(moved, now=now())
        assert view.place() == there


@pytest.mark.asyncio
async def test_a_registry_gets_the_marks_and_loses_them_under_a_server(stack):
    """An update of the registry, and the way back, while the server runs."""
    registry = stack.routed.by_origin[TEAM_ORIGIN]
    older = WithoutMarks(registry)
    stack.routed.by_origin[TEAM_ORIGIN] = older
    feeds = stack.app.state.standing_feeds = _feeds(stack)
    case = _Lost(stack, feeds, None, None, None, None)
    try:
        members = [await stack.local_member(a) for a in ("cora", "dan", "eve", "fay")]
        for member in members:
            connected = await stack.connect(member)
            assert connected.status_code == 200, connected.text
        cora, *others = members
        assert await case.answer(cora) == (200, None)
        view = feeds.follower(TEAM_ORIGIN).view
        for release, removed in zip((older, registry, older), others, strict=True):
            stack.routed.by_origin[TEAM_ORIGIN] = release
            assert await case.answer(cora) == (200, None)
            before = await stack.team_statement(removed)
            assert await case.answer(removed, before) == (200, None)
            await stack.revoke_team_certificate(removed)
            assert await case.answer(removed, before) == (403, "standing_denied")
            assert await case.answer(cora) == (200, None)
            place = view.place()
            assert (place[1] is None) == (release is older), place
        stack.routed.by_origin[TEAM_ORIGIN] = registry
        assert await case.answer(cora) == (200, None)
        assert view.place()[0] == 3 and view.place()[1] is not None
    finally:
        await case.feeds.aclose()


@pytest.mark.asyncio
async def test_a_restart_helps_only_without_an_old_statement(lost):
    """At a registry without marks, a server that starts takes its place in the
    feed from the first statement that it is shown."""
    async with lost(marks=False) as case:
        await case.restart()
        assert await case.answer(case.cora, case.last) == (503, "standing_unavailable")
        assert await case.answer(case.cora) == (503, "standing_unavailable")

        case.stack.clock.advance(timedelta(minutes=30))
        await case.restart()
        assert await case.answer(case.cora, case.last) == (401, "standing_invalid")
        assert await case.answer(case.cora) == (200, None)


@pytest.mark.asyncio
@pytest.mark.parametrize("restarted", [False, True])
@pytest.mark.parametrize("marks", [False, True])
async def test_the_feed_moved_past_what_was_lost(lost, restarted, marks):
    async with lost(marks=marks) as case:
        await _move_the_feed(case.copy_db, 10000)
        if restarted:
            await case.restart()
        # The last statement from before the loss, and then a new one.
        assert await case.answer(case.cora, case.last) == (200, None)
        assert await case.answer(case.cora) == (200, None)
        assert await case.answer(case.eve) == (200, None)
        before = await case.stack.team_statement(case.eve)
        await case.stack.revoke_team_certificate(case.eve)
        assert await case.answer(case.eve, before) == (403, "standing_denied")
        assert await case.answer(case.cora) == (200, None)


def test_the_step_is_the_guides():
    guide = Path(__file__).parents[2] / "docs" / "self-hosting-guide.md"
    step = MOVE_THE_FEED.replace("{{tables.", "awid.").replace("}}", "").strip()
    assert step + ";" in guide.read_text()
