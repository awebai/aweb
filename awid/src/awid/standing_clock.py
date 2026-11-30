"""The verifier's qualified clock for member standing.

FeedView.admit refuses without a qualified UTC time. QualifiedClock gives
one, failing closed on known synchronization loss, an unknown sync state or
a clock step until the deployment requalifies; KernelClockSync reads the
Linux kernel's NTP state (docs/awid-sot.md, "Registry revocation feed").
"""

from __future__ import annotations

import ctypes
import ctypes.util
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone


_TIME_ERROR = 5


class KernelClockSync:
    """The kernel's NTP synchronization state: True, False, or None if unknown.

    On Linux, adjtimex() with no modes returns TIME_ERROR while the clock is
    not synchronized. The libc handle is resolved once, here, so a read on
    the request path does only the clock check. Elsewhere the state is
    unknown, which is unqualified.
    """

    def __init__(self) -> None:
        self._adjtimex = None
        if sys.platform == "linux":
            try:
                libc = ctypes.CDLL(
                    ctypes.util.find_library("c") or "libc.so.6", use_errno=True
                )
                self._adjtimex = libc.adjtimex
            except (OSError, AttributeError):
                self._adjtimex = None

    def __call__(self) -> bool | None:
        if self._adjtimex is None:
            return None
        timex = ctypes.create_string_buffer(512)
        state = self._adjtimex(ctypes.byref(timex))
        if state < 0:
            return None
        return state != _TIME_ERROR


class QualifiedClock:
    """The verifier's UTC time, or None when it cannot be shown sound.

    A known synchronization loss, an unknown sync state, or a step (wall time
    moving apart from the monotonic clock beyond the tolerance) is a fault.
    A fault stays in effect until the deployment's qualification reports a
    requalification after it (``qualified_since`` returns the monotonic time
    of the latest one); steady reads alone establish no UTC error bound.
    Without a qualification source a fault holds until restart.
    """

    def __init__(
        self,
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        synchronized: Callable[[], bool | None] | None = None,
        qualified_since: Callable[[], float | None] = lambda: None,
        step_tolerance: float = 0.5,
    ) -> None:
        self._wall = wall
        self._monotonic = monotonic
        self._synchronized = (
            synchronized if synchronized is not None else KernelClockSync()
        )
        self._qualified_since = qualified_since
        self._step_tolerance = step_tolerance
        self._lock = threading.Lock()
        self._baseline: float | None = None
        self._fault_at: float | None = None

    def __call__(self) -> datetime | None:
        synchronized = self._synchronized()
        wall, monotonic = self._wall(), self._monotonic()
        offset = wall - monotonic
        with self._lock:
            if synchronized is not True:
                self._fault_at = monotonic
                return None
            if (
                self._fault_at is None
                and self._baseline is not None
                and abs(offset - self._baseline) > self._step_tolerance
            ):
                self._fault_at = monotonic
            if self._fault_at is not None:
                qualified = self._qualified_since()
                if qualified is None or qualified < self._fault_at:
                    return None
                self._fault_at = None
                self._baseline = offset
            if self._baseline is None:
                self._baseline = offset
        return datetime.fromtimestamp(wall, timezone.utc)
