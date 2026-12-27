"""One pool connection per request, lent to one borrower at a time.

pgdbm takes a pool connection for every statement, and the pool resets each
connection it gets back: a request of ten statements pays ten checkouts and
ten reset round trips. Inside a connection scope, every DatabaseManager on the
same pool lends the scope's connection instead, so a request pays one checkout
and one reset.

The lending rule keeps today's semantics. The connection is lent only while
no other borrower holds it, so a manager call made inside another manager's
transaction, or concurrent branches of a gather, still take their own pool
connections, as they always did. A scope never opens a transaction: what each
statement sees and locks is unchanged.

A borrowed operation that raises or is cancelled discards the connection: it
goes back to the pool, which resets or terminates it, and every later acquire
in the scope uses the pool. A closed scope lends nothing, so a task spawned
during a request that outlives it uses the pool too.

A scope never holds an idle connection across a wait. When a borrow ends the
scope parks its connection back in the pool unless another statement borrows
it within IDLE_PARK_SECONDS, so a request waiting on the network (AWID, a
federation peer, DNS) holds no connection and an outage elsewhere cannot
drain the pool; back-to-back statements still share one checkout.

Every checkout waits at most ACQUIRE_TIMEOUT_SECONDS for the pool; an
exhausted pool fails the request with a retryable 503 instead of hanging it.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any, AsyncIterator, Callable, Optional

import asyncpg
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from pgdbm import AsyncDatabaseManager, DatabaseConfig, TransactionManager

IDLE_PARK_SECONDS = 0.01
ACQUIRE_TIMEOUT_SECONDS = 10.0
_DEFAULT_LOCK_TIMEOUT_MS = int(DatabaseConfig().get_server_settings()["lock_timeout"])


class DatabaseUnavailable(HTTPException):
    """The pool had no connection to give within ACQUIRE_TIMEOUT_SECONDS."""

    def __init__(self) -> None:
        super().__init__(
            status_code=503,
            detail={"code": "database_unavailable", "retryable": True},
            headers={"Retry-After": "1"},
        )


logger = logging.getLogger(__name__)

# What Postgres or the driver raises when a connection is lost: a killed or
# reset backend, a shutdown, a server not yet accepting connections (recovery)
# or out of connection slots (aweb-aegq.4.17). Exact classes: their siblings
# QueryCanceledError (a statement timeout) and InterfaceError's subclasses
# (DataError, configuration errors) are not connection loss.
DATABASE_CONNECTION_ERRORS: tuple[type[BaseException], ...] = (
    asyncpg.PostgresConnectionError,
    asyncpg.AdminShutdownError,
    asyncpg.CrashShutdownError,
    asyncpg.CannotConnectNowError,
    asyncpg.TooManyConnectionsError,
    # asyncpg raises the builtin ConnectionError subclasses (refused, reset,
    # broken pipe) for a socket that fails while connecting or in use. The
    # builtin also matches them from other sources; redis-py's and httpx's
    # errors are not its subclasses, and a mislabel fails safe as a
    # retryable 503.
    ConnectionError,
)


def database_connection_error(exc: BaseException) -> BaseException | None:
    """The lost-connection error behind exc, or None.

    pgdbm wraps driver errors (QueryError), so the cause chain is read. asyncpg
    raises a bare InterfaceError for a closed connection or pool; only that
    exact class counts, never its subclasses.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, DATABASE_CONNECTION_ERRORS) or (
            type(current) is asyncpg.InterfaceError
        ):
            return current
        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__
    return None


async def _acquire_from(pool: Any) -> Any:
    try:
        return await pool.acquire(timeout=ACQUIRE_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        # Every connection busy: size is max and none is idle. Fewer than max:
        # the database did not answer while a connection was being opened.
        logger.warning(
            "database_unavailable: the pool gave no connection in %g s "
            "(size %d, idle %d, max %d)",
            ACQUIRE_TIMEOUT_SECONDS,
            pool.get_size(),
            pool.get_idle_size(),
            pool.get_max_size(),
        )
        raise DatabaseUnavailable() from None


class ConnectionScope:
    """The connection that the statements of one scope share."""

    def __init__(self) -> None:
        self._pool: Optional[Any] = None
        self._connection: Optional[Any] = None
        self._borrowed = False
        self._discarded = False
        self._idle_park: Optional[asyncio.TimerHandle] = None
        self._parking: Optional[asyncio.Task] = None
        self.memo: dict[str, Any] = {}
        self.closed = False

    def lends_for(self, pool: Any) -> bool:
        return (
            not self.closed
            and not self._discarded
            and not self._borrowed
            and (self._pool is None or self._pool is pool)
        )

    @asynccontextmanager
    async def borrow(self, pool: Any) -> AsyncIterator[Any]:
        self._borrowed = True
        self._cancel_idle_park()
        try:
            if self._connection is None:
                self._connection = await _acquire_from(pool)
                self._pool = pool
            try:
                yield self._connection
            except BaseException:
                self._discarded = True
                raise
        finally:
            self._borrowed = False
            if self.closed or self._discarded:
                await self._release()
            else:
                self._idle_park = asyncio.get_running_loop().call_later(
                    IDLE_PARK_SECONDS, self._park_when_idle
                )

    def _cancel_idle_park(self) -> None:
        if self._idle_park is not None:
            self._idle_park.cancel()
            self._idle_park = None

    def _park_when_idle(self) -> None:
        self._idle_park = None
        if not self._borrowed and self._connection is not None:
            self._parking = asyncio.ensure_future(self.park())

    async def park(self) -> None:
        """Return the connection to the pool while nothing borrows it; the next
        statement in the scope checks out a fresh one."""
        if not self._borrowed:
            await self._release()

    async def close(self) -> None:
        self.closed = True
        self.memo = {}
        self._cancel_idle_park()
        if not self._borrowed:
            await self._release()

    async def _release(self) -> None:
        connection, self._connection = self._connection, None
        if connection is not None:
            assert self._pool is not None
            await self._pool.release(connection)


_active_scope: ContextVar[Optional[ConnectionScope]] = ContextVar(
    "aweb_connection_scope", default=None
)


@asynccontextmanager
async def connection_scope() -> AsyncIterator[ConnectionScope]:
    """Share one connection among the statements run inside this block.

    Inside an open scope this joins it; inside a closed one (a stream body
    after its response started) it opens a scope of its own.
    """
    active = _active_scope.get()
    if active is not None and not active.closed:
        yield active
        return
    scope = ConnectionScope()
    token = _active_scope.set(scope)
    try:
        yield scope
    finally:
        try:
            await scope.close()
        finally:
            _active_scope.reset(token)


def request_memo() -> Optional[dict[str, Any]]:
    """Facts read once for the request whose scope is open, or None.

    The memo lives exactly as long as the scope lends its connection: it is
    empty and unreachable once the response starts, so a streaming body, a
    background task or anything else that outlives the request reads afresh.
    """
    active = _active_scope.get()
    if active is None or active.closed:
        return None
    return active.memo


# The database connections the running task holds, one entry per open
# acquire or transaction, outermost first (aweb-aegq.2.9). No request may hold
# one while it waits on the network; a guard checks this at every outbound
# call. A scope's connection counts only while a statement borrows it. Each
# entry is "" unless a holder reader is set, so production only counts.
_held_by: ContextVar[tuple[str, ...]] = ContextVar(
    "aweb_connection_held_by", default=()
)
_holder_reader: Optional[Callable[[], str]] = None


def connection_held() -> bool:
    """Whether the running task holds a database connection now."""
    return bool(_held_by.get())


def connection_holders() -> tuple[str, ...]:
    """Who holds each connection the running task holds, outermost first."""
    return _held_by.get()


def track_connection_holders(
    reader: Optional[Callable[[], str]],
) -> Optional[Callable[[], str]]:
    """Name each holder with reader() when it takes its connection, or stop.

    Returns the reader it replaces, for the caller to put back. For a guard in
    tests: reading the caller costs a stack walk per acquire.
    """
    global _holder_reader
    previous, _holder_reader = _holder_reader, reader
    return previous


@asynccontextmanager
async def _holding() -> AsyncIterator[None]:
    held = _held_by.get()
    _held_by.set(held + (_holder_reader() if _holder_reader is not None else "",))
    try:
        yield
    finally:
        _held_by.set(held)


class DatabaseManager(AsyncDatabaseManager):
    """A pgdbm manager that lends the active connection scope's connection."""

    def __init__(
        self, *args: Any, ensure_lock_timeout: bool = False, **kwargs: Any
    ) -> None:
        super().__init__(*args, **kwargs)
        self._ensure_lock_timeout = ensure_lock_timeout

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[TransactionManager]:
        async with super().transaction() as tx:
            # A borrowed or transaction-pooled connection can lack pgdbm's
            # startup settings. Scope the existing default to our transaction
            # and preserve any finite timeout the host configured.
            if (
                self._ensure_lock_timeout
                and await tx.fetch_value("SHOW lock_timeout") == "0"
            ):
                await tx.execute(f"SET LOCAL lock_timeout = {_DEFAULT_LOCK_TIMEOUT_MS}")
            yield tx

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[Any]:
        scope = _active_scope.get()
        if self._pool is None:
            async with super().acquire() as connection:  # raises pgdbm's PoolError
                async with _holding():
                    yield connection
            return
        if scope is None or not scope.lends_for(self._pool):
            connection = await _acquire_from(self._pool)
            try:
                async with _holding():
                    yield connection
            finally:
                await self._pool.release(connection)
            return
        async with scope.borrow(self._pool) as connection:
            async with _holding():
                yield connection


class ConnectionScopeMiddleware:
    """Open a connection scope for each HTTP request, closed when its response starts.

    Statements in a streaming body, in background tasks or in anything else
    that runs after the response starts take pool connections, as without a
    scope. Installed inside another scope (a mounted app), it joins that one.

    Installed outermost, it also answers an exhausted pool or a lost database
    connection (DATABASE_CONNECTION_ERRORS) that surfaced before any response
    started, in a route or in another middleware, with the retryable 503
    rather than letting it become a 500.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        response_started = False
        async with connection_scope() as connections:

            async def send_closing_on_start(message: dict) -> None:
                nonlocal response_started
                if message["type"] == "http.response.start":
                    response_started = True
                    await connections.close()
                await send(message)

            try:
                await self.app(scope, receive, send_closing_on_start)
            except Exception as exc:
                if response_started:
                    raise
                if not isinstance(exc, DatabaseUnavailable):
                    lost = database_connection_error(exc)
                    if lost is None:
                        raise
                    logger.warning(
                        "database_unavailable: the database connection was lost (%s)",
                        type(lost).__name__,
                    )
                    exc = DatabaseUnavailable()
                await JSONResponse(
                    {"detail": exc.detail},
                    status_code=exc.status_code,
                    headers=exc.headers,
                )(
                    scope,
                    receive,
                    send,
                )
