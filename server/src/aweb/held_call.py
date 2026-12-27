"""A call that the service holds open while nothing waits for its caller.

A caller that asks again and again for work that is rarely there, such as a
person's computer asking for its owner's acts, is answered as soon as something
waits for it, or empty when the hold ends. Whoever writes the work records a
wake under the caller's key (``aweb.agent_wake``), so a held call asks the
database nothing while it waits, and holds none of its connections.
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from typing import TypeVar

from fastapi import Request

from aweb.agent_wake import AgentWakeHub
from aweb.application_state import native_application_state

# How long a call is held: a random time between the two, so that calls that
# began together do not come back together. aweb 0.1.11 and older give up on a
# call whose answer has not begun after 30 seconds.
HOLD_SECONDS = (20.0, 25.0)

Found = TypeVar("Found")


async def held(
    request: Request, *, key: str, look: Callable[[], Awaitable[Found]]
) -> Found:
    """What ``look`` finds, waited for while it finds nothing.

    The call listens before it looks, so nothing written between the two is
    missed. A wake that Redis lost costs the rest of one hold, since the next
    call looks again. A process that hears no wakes holds nothing.
    """
    hub: AgentWakeHub | None = getattr(
        native_application_state(request.app.state), "agent_wake_hub", None
    )
    if hub is None or not hub.is_running:
        return await look()
    ends = asyncio.get_running_loop().time() + random.uniform(*HOLD_SECONDS)
    async with hub.subscribe([key]) as wakes:
        while True:
            wakes.take()
            if found := await look():
                return found
            try:
                async with asyncio.timeout_at(ends):
                    await wakes.wait()
            except TimeoutError:
                return found
