"""Bound fresh authority reads for passive participant mail."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import math

from aweb.live_authority import elapsed

STATUS_MAX_AGE_SECONDS = 2
# One fresh read per team per pace; a read may wait longer than one pace, so
# the read queued behind one same-team read is served, and the read behind
# two is refused. Freshness counts from when the read begins.
TEAM_PACE_SECONDS = 1
MAX_WAIT_SECONDS = 1.5


class MailChangeReadBudget:
    """Bound live verification work across one process, without caching authority."""

    def __init__(self) -> None:
        self._slots = asyncio.Semaphore(4)
        self._pace = asyncio.Lock()
        self._process_next = 0.0
        self._issuer_next: dict[str, float] = {}
        self._team_next: dict[str, float] = {}

        self._waiting: dict[tuple[str, ...], asyncio.Task] = {}
        self._reads: set[asyncio.Task] = set()

    async def observe(self, key: tuple[str, ...], read):
        # Only jobs present before acquisition can use the same observation.
        # The exact authority/credential key is supplied by the route.
        task = self._waiting.get(key)
        if task is None:
            task = asyncio.create_task(self._observe(key, read))
            self._waiting[key] = task
            self._reads.add(task)
            task.add_done_callback(self._read_finished)
        return await asyncio.shield(task)

    def _read_finished(self, task: asyncio.Task) -> None:
        self._reads.discard(task)
        if not task.cancelled():
            task.exception()

    async def _observe(self, key, read):
        try:
            issuer, team, *_ = key
            async with self.acquire(issuer, team) as began:
                del self._waiting[key]
                async with asyncio.timeout(STATUS_MAX_AGE_SECONDS):
                    return began, await read()
        finally:
            if self._waiting.get(key) is asyncio.current_task():
                del self._waiting[key]

    async def close(self) -> None:
        pending = tuple(self._reads)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    @asynccontextmanager
    async def acquire(self, issuer: str, team: str):
        requested = elapsed()
        took_slot = False
        try:
            async with asyncio.timeout(MAX_WAIT_SECONDS):
                await self._slots.acquire()
                took_slot = True
                async with self._pace:
                    now = elapsed()
                    if not math.isfinite(now):
                        raise TimeoutError
                    earliest = max(
                        self._process_next,
                        self._issuer_next.get(issuer, 0.0),
                        self._team_next.get(team, 0.0),
                    )
                    if earliest > now:
                        await asyncio.sleep(earliest - now)
                    began = elapsed()
                    if not 0 <= began - requested <= MAX_WAIT_SECONDS:
                        raise TimeoutError
                    self._issuer_next = {
                        key: until
                        for key, until in self._issuer_next.items()
                        if until > began
                    }
                    self._team_next = {
                        key: until
                        for key, until in self._team_next.items()
                        if until > began
                    }
                    self._process_next = began + 0.25
                    self._issuer_next[issuer] = began + 0.5
                    self._team_next[team] = began + TEAM_PACE_SECONDS
            yield began
        finally:
            if took_slot:
                self._slots.release()
