"""How many registries named by members' domains one server follows."""

import asyncio

import httpx
import pytest
import pytest_asyncio

from awid.member_standing import MAX_NAMED_REGISTRY_DENIES, RegistryFeedReader
from awid.registry import RegistryClient
from nacl.signing import SigningKey

from aweb import standing_admission
from aweb.standing_admission import StandingFeeds

HOME, PINNED = "https://registry.example", "https://pinned.example"
MOST = standing_admission.MAX_NAMED_REGISTRIES_FOLLOWED


def named(n: int) -> str:
    return f"https://r{n}.example"


@pytest_asyncio.fixture
async def world():
    """Feeds that poll without a pause, over registries that answer nothing."""
    asked: list[str] = []

    def refuse(request):
        asked.append(request.url.host)
        return httpx.Response(503)

    client = RegistryClient(HOME, transport=httpx.MockTransport(refuse))
    moment = [1000.0]
    feeds = StandingFeeds(
        clock=lambda: None,
        reader_for=lambda issuer: RegistryFeedReader(client, issuer),
        pins={PINNED: bytes(SigningKey.generate().verify_key)},
        poll_interval=0,
        home=HOME,
        monotonic=lambda: moment[0],
    )
    yield feeds, moment, asked
    await feeds.aclose()
    await client.aclose()


async def _settle():
    for _ in range(50):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_a_registry_past_the_limit_is_not_followed(world):
    feeds, _moment, asked = world
    followed = [feeds.follower(named(n)) for n in range(MOST)]
    assert None not in followed
    assert feeds.follower(named(MOST)) is None
    assert feeds.follower(named(0)) is followed[0]
    # The server's own registry and its pinned ones always are.
    assert feeds.follower(HOME) is not None
    assert feeds.follower(PINNED) is not None
    await _settle()
    assert f"r{MOST}.example" not in asked
    assert {"r0.example", f"r{MOST - 1}.example", "registry.example"} <= set(asked)


@pytest.mark.asyncio
async def test_a_registry_nobody_needs_is_no_longer_followed(world):
    feeds, moment, asked = world
    kept = [feeds.follower(HOME), feeds.follower(PINNED)]
    for n in range(MOST):
        feeds.follower(named(n))
    moment[0] += standing_admission.NAMED_REGISTRY_IDLE_SECONDS - 1
    await _settle()
    assert feeds.follower(named(MOST)) is None
    still = feeds.follower(named(0))
    moment[0] += 2
    await _settle()
    asked.clear()
    await _settle()
    assert "r0.example" in asked and "r1.example" not in asked
    assert feeds.follower(named(0)) is still
    assert feeds.follower(named(MOST)) is not None
    assert [feeds.follower(HOME), feeds.follower(PINNED)] == kept
    assert len(feeds._tasks) == len(feeds._followers) == 4


@pytest.mark.asyncio
async def test_only_a_named_registrys_denies_are_bounded(world):
    feeds, _moment, _asked = world
    key = bytes(SigningKey.generate().verify_key)
    bounds = {
        issuer: feeds.follower(issuer)._cold_view(key)._max_denies
        for issuer in (HOME, PINNED, named(0))
    }
    assert bounds == {HOME: None, PINNED: None, named(0): MAX_NAMED_REGISTRY_DENIES}


@pytest.mark.asyncio
async def test_the_server_tells_its_own_registry_from_the_named_ones():
    client = RegistryClient(HOME + "/")
    feeds = standing_admission.build_standing_feeds(client)
    try:
        assert feeds._home == HOME
    finally:
        await feeds.aclose()
        await client.aclose()
