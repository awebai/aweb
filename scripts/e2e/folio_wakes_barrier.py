"""The folio-wakes server's barrier: it can hold one request's answer, and the
native runner's side of it.

While <barrier>/armed names a request ("METHOD /path"), the server handles that
request in full, marks <barrier>/held, and sends the answer only once
<barrier>/release exists. The native runner changes the client's home in that
wait, after the server committed. A hold the runner never releases ends after
hold_seconds with a 504 instead of the answer, and the markers are always
cleared.
"""

import asyncio
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path


class HeldAnswer:
    """Holds the armed request's complete answer until the runner releases it."""

    def __init__(self, inner, barrier: Path, hold_seconds: float = 180):
        self.inner = inner
        self.barrier = barrier
        self.hold_seconds = hold_seconds

    async def __call__(self, scope, receive, send):
        armed = self.barrier / "armed"
        if (
            scope["type"] != "http"
            or not armed.exists()
            or armed.read_text().strip() != f"{scope['method']} {scope['path']}"
        ):
            return await self.inner(scope, receive, send)
        armed.unlink()
        answer = []

        async def keep(message):
            answer.append(message)

        await self.inner(scope, receive, keep)
        released = False
        try:
            (self.barrier / "held").write_text("")
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.hold_seconds
            while not (released := (self.barrier / "release").exists()):
                if loop.time() > deadline:
                    break
                await asyncio.sleep(0.05)
        finally:
            for name in ("release", "held"):
                (self.barrier / name).unlink(missing_ok=True)
        if not released:
            # The runner never released the hold: the command gets this answer
            # instead, so the run fails rather than waiting.
            await send({"type": "http.response.start", "status": 504, "headers": []})
            await send(
                {"type": "http.response.body", "body": b"barrier never released"}
            )
            return
        for message in answer:
            await send(message)


def clear(barrier: Path) -> None:
    for name in ("armed", "held", "release"):
        (barrier / name).unlink(missing_ok=True)


def stop(process, barrier: Path, grace: float = 30):
    """Release any hold, then let the process end, terminating and finally
    killing it if it does not: every wait is bounded and the process is reaped.
    A hold in place is cleared only once the server has taken the release (it
    removes held), so an answer is never left waiting for a release that was
    already cleared. Returns the process's output."""
    holding_answer = (barrier / "held").exists()
    (barrier / "release").write_text("")
    try:
        try:
            return process.communicate(timeout=grace)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                return process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                return process.communicate(timeout=10)
    finally:
        deadline = time.monotonic() + 10
        while (
            holding_answer
            and (barrier / "held").exists()
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        clear(barrier)


def release(process, barrier: Path, timeout: float = 120):
    """Release the hold and wait for the command; a command that does not end
    is stopped by holding() on the way out."""
    (barrier / "release").write_text("")
    try:
        return process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AssertionError("the released command did not finish") from None


@contextmanager
def holding(
    request: str,
    command: list[str],
    barrier: Path,
    *,
    wait: float = 120,
    grace: float = 30,
    **popen,
):
    """Run command with request's answer held by the server once handled, and
    yield the process with the hold in place. However the body ends, a process
    still running is released, stopped and reaped within the bounds and the
    markers are cleared; a failure in the body is the failure raised."""
    clear(barrier)
    (barrier / "armed").write_text(request)
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **popen
    )
    try:
        deadline = time.monotonic() + wait
        while not (barrier / "held").exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise AssertionError(
                    f"{request} was never held (exit {process.returncode})"
                )
            time.sleep(0.05)
        yield process
    except BaseException:
        if process.poll() is None:
            try:
                out, err = stop(process, barrier, grace)
                print(
                    f"stopped the held command:\n{out}\n{err}",
                    file=sys.stderr,
                    flush=True,
                )
            except Exception as cleanup:  # the body's failure is the one reported
                print(
                    f"stopping the held command failed: {cleanup!r}",
                    file=sys.stderr,
                    flush=True,
                )
        clear(barrier)
        raise
    if process.poll() is None:
        stop(process, barrier, grace)
    clear(barrier)
