"""A call held while nothing waits for its caller, on the real Redis."""

from __future__ import annotations

import asyncio
import os
from time import monotonic
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis

from aweb import held_call
from aweb.agent_wake import (
    AgentWakeHub,
    AgentWakePublisher,
    agent_wake_scope,
    machine_wake_key,
    record_agent_wake,
)


class Service:
    """A route that holds its calls for one computer, and what waits there."""

    def __init__(self, redis) -> None:
        self.waiting: list[str] = []
        self.looks = 0
        self.key = machine_wake_key(f"did:aw:{uuid4().hex}")
        self.publisher = AgentWakePublisher(redis)
        self.app = FastAPI()
        self.app.state.agent_wake_hub = AgentWakeHub(redis)
        self.looked = asyncio.Event()
        self.before_answer = lambda: None

        async def look() -> list[str]:
            self.looks += 1
            found = list(self.waiting)
            self.before_answer()
            self.looked.set()
            return found

        @self.app.get("/acts")
        async def acts(request: Request) -> list[str]:
            return await held_call.held(request, key=self.key, look=look)

        self.client = AsyncClient(
            transport=ASGITransport(app=self.app), base_url="http://test"
        )

    def write(self, act: str) -> None:
        with agent_wake_scope(self.publisher):
            self.waiting.append(act)
            record_agent_wake(self.key, "act")

    async def call(self) -> tuple[list[str], float]:
        began = monotonic()
        answer = await self.client.get("/acts")
        assert answer.status_code == 200, answer.text
        return answer.json(), monotonic() - began


@pytest_asyncio.fixture
async def service():
    url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    async with Redis.from_url(url, decode_responses=True) as redis:
        service = Service(redis)
        await service.app.state.agent_wake_hub.start()
        yield service
        await service.client.aclose()
        await service.publisher.close()
        await service.app.state.agent_wake_hub.close()


@pytest.mark.asyncio
async def test_a_held_call_answers_when_the_act_is_written(service):
    call = asyncio.create_task(service.call())
    await asyncio.wait_for(service.looked.wait(), 5)
    service.write("start")
    acts, waited = await asyncio.wait_for(call, 5)
    assert acts == ["start"]
    assert waited < held_call.HOLD_SECONDS[0] / 4
    # Once when it began and once when it was woken: nothing in between.
    assert service.looks == 2


@pytest.mark.asyncio
async def test_what_waits_already_is_answered_at_once(service):
    service.waiting.append("stop")
    assert (await service.call())[0] == ["stop"]
    assert service.looks == 1


@pytest.mark.asyncio
async def test_an_act_written_while_the_call_looks_is_not_missed(service):
    def write_behind_it() -> None:
        service.before_answer = lambda: None
        service.write("start")

    service.before_answer = write_behind_it
    assert (await asyncio.wait_for(service.call(), 5))[0] == ["start"]


@pytest.mark.asyncio
async def test_a_hold_ends_empty_after_one_look(service, monkeypatch):
    monkeypatch.setattr(held_call, "HOLD_SECONDS", (0.3, 0.4))
    acts, waited = await service.call()
    assert (acts, service.looks) == ([], 1)
    assert 0.3 <= waited < 3


@pytest.mark.asyncio
async def test_a_process_that_hears_no_wakes_holds_nothing(service):
    await service.app.state.agent_wake_hub.close()
    acts, waited = await service.call()
    assert (acts, service.looks) == ([], 1)
    assert waited < 1
