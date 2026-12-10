"""A finished test's app does not stay in memory."""

import gc
import weakref

import anyio.to_thread
import pytest
import pytest_asyncio

apps = []


@pytest_asyncio.fixture
async def app(client):
    await anyio.to_thread.run_sync(int)
    yield client._transport.app


@pytest.mark.asyncio
@pytest.mark.parametrize("turn", range(3))
async def test_an_app_is_released_when_its_test_ends(app, turn):
    gc.collect()
    assert [earlier() for earlier in apps] == [None] * len(apps)
    apps.append(weakref.ref(app))
