"""No product code waits on the network while it holds a database connection.

aweb-aegq.2 Part 3, built as aweb-aegq.2.9. The rule: no request holds a
database connection, a transaction or a row lock while it waits on the network
(the registry, another server, a hook, Redis). About ten sites were fixed by
hand; this guard keeps the class from coming back.

Every outbound HTTP request (httpx.AsyncClient.send, which every registry,
federation and hook client uses) and every Redis command or read (the
redis.asyncio connection, which pipelines and pub/sub waits use too) asks
aweb.connection_scope who holds a connection in the running task. When a
product function does, the call is recorded under that holder: the outermost
product frame that took a connection still open (``aweb/<path>.py:<function>``).
A test that made such a call fails at teardown, naming the holder, the call
and the product frame that made it. The guard only observes: the call itself
goes ahead, so product code that catches a network error cannot hide it.

Holders still open on their own cards are allowlisted in
connection_held_allowlist.py, each naming its card; the list may only shrink.
A connection the test itself holds is not a product holder and is not checked.

Limits: a task spawned while a connection is held inherits the holder; network
I/O that bypasses httpx and redis.asyncio (DNS, raw sockets) is not seen.
"""

from __future__ import annotations

import sys
from functools import lru_cache
from inspect import CO_ASYNC_GENERATOR
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from redis.asyncio.connection import AbstractConnection

import aweb
from aweb import connection_scope

_PRODUCT_ROOT = Path(aweb.__file__).resolve().parent
_SKIPPED = (Path(connection_scope.__file__).resolve(), Path(__file__).resolve())


@lru_cache(maxsize=None)
def _under(filename: str, roots: tuple[Path, ...]) -> str:
    """filename as root/relative path when it lies under a root, else "".

    Cached: the holder reader asks this for every frame of every acquire.
    """
    path = Path(filename).resolve()
    if path in _SKIPPED:
        return ""
    for root in roots:
        if path.is_relative_to(root):
            return f"{root.name}/{path.relative_to(root).as_posix()}"
    return ""


@dataclass(frozen=True)
class Violation:
    holder: str
    call: str
    caller: str

    def __str__(self) -> str:
        return f"{self.holder} held a database connection across {self.call} (called from {self.caller})"


@dataclass
class ConnectionHeldGuard:
    """Records network calls made while product code holds a connection."""

    roots: tuple[Path, ...] = (_PRODUCT_ROOT,)
    allowlist: dict[str, str] = field(default_factory=dict)
    active: bool = False
    violations: list[Violation] = field(default_factory=list)

    def site(self, *, skip: int = 0) -> str:
        """The innermost frame under a root, as path:function, or "".

        Frames of async generators are passed over (see below).
        """
        frame = sys._getframe(skip + 1)
        while frame is not None:
            code = frame.f_code
            # An @asynccontextmanager body (an async generator) is a helper
            # such as a stage-ownership wrapper: name whoever entered it.
            if not code.co_flags & CO_ASYNC_GENERATOR:
                name = _under(code.co_filename, self.roots)
                if name:
                    return f"{name}:{code.co_name}"
            frame = frame.f_back
        return ""

    def note(self, call: str) -> None:
        if not self.active:
            return
        holders = [holder for holder in connection_scope.connection_holders() if holder]
        if not holders or holders[0] in self.allowlist:
            return
        violation = Violation(
            holders[0], call, self.site(skip=1) or "outside the product"
        )
        if violation not in self.violations:
            self.violations.append(violation)

    def start(self) -> None:
        self.violations = []
        self.active = True

    def stop(self) -> list[Violation]:
        self.active = False
        found, self.violations = self.violations, []
        return found


_current: ConnectionHeldGuard | None = None


def install(guard: ConnectionHeldGuard) -> ConnectionHeldGuard:
    """Route every outbound HTTP request and Redis call through guard.note.

    Once per process; later calls return the guard already installed.
    """
    global _current
    if _current is not None:
        return _current
    _current = guard
    connection_scope.track_connection_holders(lambda: _current.site(skip=1))

    send = httpx.AsyncClient.send

    async def guarded_send(self, request, **kwargs):
        _current.note(f"HTTP {request.method} {request.url.host}{request.url.path}")
        return await send(self, request, **kwargs)

    send_packed_command = AbstractConnection.send_packed_command
    read_response = AbstractConnection.read_response

    async def guarded_send_packed_command(self, command, *args, **kwargs):
        _current.note("Redis command")
        return await send_packed_command(self, command, *args, **kwargs)

    async def guarded_read_response(self, *args, **kwargs):
        _current.note("Redis read")
        return await read_response(self, *args, **kwargs)

    httpx.AsyncClient.send = guarded_send
    AbstractConnection.send_packed_command = guarded_send_packed_command
    AbstractConnection.read_response = guarded_read_response
    return guard


@contextmanager
def observing(guard: ConnectionHeldGuard) -> Iterator[ConnectionHeldGuard]:
    """Let guard stand in for the installed one, for the guard's own tests."""
    global _current
    assert _current is not None, "install a guard first"
    previous, _current = _current, guard
    try:
        yield guard
    finally:
        _current = previous
