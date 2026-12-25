"""Say what a request waited for when it ran into its client's limit.

A test's client, the server and the registry run on one event loop. When a
request gets no answer in time, httpx.ReadTimeout says nothing of the cause.
StallReportingClient looks shortly before the limit, and again at it, and adds
to the error:

- where every task of the loop waits, server and registry included;
- the sessions of the test's own database, with who blocks whom;
- where the loop's own thread is, seen from another thread: a loop that is
  blocked runs no task, so its tasks show nothing.

A request that is answered late, after the first look, is a warning with the
same report.
"""

from __future__ import annotations

import asyncio
import sys
import threading
import time
import traceback
import warnings

import asyncpg
import httpx

# The first look, as a part of the client's limit.
_LOOK_AT = 0.8

_SESSIONS = """
    SELECT pid, state, wait_event_type, wait_event, pg_blocking_pids(pid) AS blocked_by,
           round(extract(epoch FROM clock_timestamp() - xact_start)::numeric, 2) AS in_transaction,
           round(extract(epoch FROM clock_timestamp() - query_start)::numeric, 2) AS since_query,
           left(regexp_replace(query, '\\s+', ' ', 'g'), 200) AS query
    FROM pg_stat_activity
    WHERE datname = current_database() AND pid <> pg_backend_pid()
      AND (state <> 'idle' OR wait_event_type = 'Lock')
    ORDER BY xact_start NULLS LAST
"""


def _short(path: str) -> str:
    for part in ("/site-packages/", "/server/", "/awid/"):
        if part in path:
            return path.rsplit(part, 1)[1]
    return path


class RequestStalled(UserWarning):
    """A request of the test's client was answered only near its limit."""


def _waits(coroutine) -> list[str]:
    """The frames of a suspended coroutine, down to what it waits for.

    Task.get_stack gives only the outermost one.
    """
    lines = []
    while coroutine is not None:
        for kind in ("cr", "gi", "ag"):
            frame = getattr(coroutine, f"{kind}_frame", None)
            if frame is not None:
                code = frame.f_code
                lines.append(
                    f"{_short(code.co_filename)}:{frame.f_lineno} {code.co_qualname}"
                )
                break
        inner = None
        for name in ("cr_await", "gi_yieldfrom", "ag_await"):
            inner = inner or getattr(coroutine, name, None)
        if inner is None and not lines:
            break
        if inner is not None and not any(
            hasattr(inner, f"{kind}_frame") for kind in ("cr", "gi", "ag")
        ):
            lines.append(f"waits for {inner!r}"[:200])
            break
        coroutine = inner
    return lines


def tasks_report(loop: asyncio.AbstractEventLoop) -> str:
    parts = []
    for task in asyncio.all_tasks(loop):
        parts.append(f"task {task.get_name()}")
        parts.extend(f"    {line}" for line in _waits(task.get_coro()))
    return "\n".join(parts)


async def _sessions_report(connect) -> str:
    """Read on a connection of its own: the pool may be what is stuck."""
    try:
        async with asyncio.timeout(1):
            connection = await connect()
            try:
                rows = await connection.fetch(_SESSIONS)
            finally:
                await connection.close()
    except (TimeoutError, OSError, asyncpg.PostgresError) as exc:
        return f"not read: {exc!r}"
    return "\n".join(str(dict(row)) for row in rows) or "none is active or waits"


class StallReportingClient(httpx.AsyncClient):
    def __init__(self, *args, pool: asyncpg.Pool, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._pool = pool

    def _connect(self):
        return asyncpg.connect(*self._pool._connect_args, **self._pool._connect_kwargs)

    async def send(self, request, **kwargs):
        limit = request.extensions.get("timeout", {}).get("read")
        if limit is None:
            return await super().send(request, **kwargs)
        loop, thread_id = asyncio.get_running_loop(), threading.get_ident()
        started, report = time.monotonic(), []

        def add(what: str, text: str) -> None:
            after = time.monotonic() - started
            report.append(f"--- {what}, after {after:.2f} s ---\n{text}")

        def thread_look() -> None:
            frame = sys._current_frames().get(thread_id)
            add("the loop's thread", "".join(traceback.format_stack(frame)[-12:]))

        async def loop_look() -> None:
            add("tasks", tasks_report(loop))
            pool = self._pool
            add("pool", f"{pool.get_size()} connections, {pool.get_idle_size()} idle")
            add("database", await _sessions_report(self._connect))

        looked = asyncio.create_task(_after(limit * _LOOK_AT, loop_look))
        timer = threading.Timer(limit * _LOOK_AT, thread_look)
        timer.daemon = True
        timer.start()
        about = f"{request.method} {request.url.path}"
        try:
            response = await super().send(request, **kwargs)
        except httpx.TimeoutException as exc:
            add("tasks", tasks_report(loop))
            add("database", await _sessions_report(self._connect))
            exc.add_note(f"{about} had no answer in {limit} s.\n" + "\n".join(report))
            raise
        finally:
            timer.cancel()
            looked.cancel()
        if report:
            warnings.warn(
                RequestStalled(
                    f"{about} was answered after {time.monotonic() - started:.2f} s"
                    f" of {limit}.\n" + "\n".join(report)
                ),
                stacklevel=2,
            )
        return response


async def _after(delay: float, look) -> None:
    await asyncio.sleep(delay)
    await look()
