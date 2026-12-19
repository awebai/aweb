"""The verifier's qualified clock for member standing.

FeedView.admit refuses without a qualified time. A qualified time is an
interval [earliest, latest] known to contain true UTC: admission needs the
whole interval inside the statement's window (docs/awid-sot.md, "Registry
revocation feed"). QualifiedClock builds it from the deployment's time
owner's evidence, anchored at that evidence's own acquisition and carried
forward on an elapsed clock, and fails closed when that evidence is absent,
invalid, unbounded or older than a detected fault.
"""

from __future__ import annotations

import ctypes
import errno
import math
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


@dataclass(frozen=True)
class TimeInterval:
    """True UTC lies in [earliest, latest]; ``provenance`` names its source."""

    earliest: datetime
    latest: datetime
    provenance: str

    def __post_init__(self) -> None:
        if self.earliest.tzinfo is None or self.latest.tzinfo is None:
            raise ValueError("A qualified time interval is timezone-aware.")
        if self.earliest > self.latest:
            raise ValueError("A qualified time interval has earliest <= latest.")


@dataclass(frozen=True)
class ClockEvidence:
    """One coherent observation from the deployment's time owner.

    At elapsed-clock time ``acquired_at`` true UTC was within ``error_bound``
    seconds of ``utc_at_acquisition`` (POSIX seconds). ``drift_bound`` is how
    much the bound may grow per elapsed second since. The interval is carried
    forward from this acquisition, never re-centred on a later wall clock, and
    reading the same evidence again does not restart its growth.
    """

    utc_at_acquisition: float
    error_bound: float
    acquired_at: float
    drift_bound: float
    provenance: str


def _boottime() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


# An elapsed clock that keeps counting through suspend; without one the
# carried-forward interval cannot be shown to contain UTC.
_DEFAULT_ELAPSED = _boottime if hasattr(time, "CLOCK_BOOTTIME") else None


class QualifiedClock:
    """The verifier's UTC interval, or None when it cannot be shown sound.

    With no time-owner evidence source, or with no suspend-inclusive elapsed clock, it is
    never qualified. Missing, invalid, non-finite or over-ceiling evidence is
    a fault that holds until evidence acquired after it arrives; the read that
    detects it never clears it. An elapsed reading that is non-finite or goes
    back ends this instance's qualification for good.
    """

    def __init__(
        self,
        *,
        elapsed: Callable[[], float] | None = _DEFAULT_ELAPSED,
        evidence: Callable[[], ClockEvidence | None] | None = None,
        ceiling: float | None = None,
    ) -> None:
        self._elapsed = elapsed
        self._evidence = evidence
        self._ceiling = ceiling
        self._lock = threading.Lock()
        self._fault_at: float | None = None
        # The latest elapsed reading: the clock must never be seen going back.
        self._latest_elapsed: float | None = None
        # Elapsed continuity lost: no evidence can requalify this instance.
        self._discontinuous = False

    def __call__(self) -> TimeInterval | None:
        if (
            self._evidence is None
            or self._elapsed is None
            or not _finite(self._ceiling)
        ):
            return None
        evidence = self._evidence()
        now = self._elapsed()
        with self._lock:
            if self._discontinuous:
                return None
            if not _finite(now) or (
                self._latest_elapsed is not None and now < self._latest_elapsed
            ):
                # The elapsed coordinate itself is no longer trusted, so no
                # timestamp in it can prove evidence came after the fault:
                # terminal for this instance. A new one still needs fresh,
                # coherent evidence in its own elapsed epoch.
                self._discontinuous = True
                return None
            self._latest_elapsed = now
            interval = _interval(evidence, now, self._ceiling)
            if interval is None:
                self._fault_at = (
                    now if self._fault_at is None else max(self._fault_at, now)
                )
                return None
            if self._fault_at is not None:
                if evidence.acquired_at <= self._fault_at:
                    return None
                self._fault_at = None
        return interval


# A reading is refused past this bound. systemd-timesyncd zeroes the kernel's
# bound at most every 2048 s and the kernel grows it 500 ppm, so a clock it
# keeps synchronised reaches 1.024 s.
KERNEL_CLOCK_CEILING = 1.25
# How fast the kernel grows its own bound between synchronisations.
_KERNEL_DRIFT = 500e-6

# linux/timex.h
_STA_UNSYNC, _STA_CLOCKERR, _STA_NANO = 0x0040, 0x1000, 0x2000
# TIME_OK, a leap second announced or just taken. TIME_OOP, the leap second
# itself, and TIME_ERROR, an unsynchronised clock, are refused.
_KERNEL_STATES = {0, 1, 2, 4}


class _Timex(ctypes.Structure):
    """struct timex, as 64-bit Linux lays it out."""

    _fields_ = [
        ("modes", ctypes.c_uint),
        ("offset", ctypes.c_long),
        ("freq", ctypes.c_long),
        ("maxerror", ctypes.c_long),
        ("esterror", ctypes.c_long),
        ("status", ctypes.c_int),
        ("constant", ctypes.c_long),
        ("precision", ctypes.c_long),
        ("tolerance", ctypes.c_long),
        ("time_sec", ctypes.c_long),
        ("time_usec", ctypes.c_long),
        ("tick", ctypes.c_long),
        ("ppsfreq", ctypes.c_long),
        ("jitter", ctypes.c_long),
        ("shift", ctypes.c_int),
        ("stabil", ctypes.c_long),
        ("jitcnt", ctypes.c_long),
        ("calcnt", ctypes.c_long),
        ("errcnt", ctypes.c_long),
        ("stbcnt", ctypes.c_long),
        ("tai", ctypes.c_int),
        ("reserved", ctypes.c_int * 11),
    ]


def _libc_adjtimex() -> Callable[[_Timex], int] | None:
    if sys.platform != "linux" or ctypes.sizeof(ctypes.c_long) != 8:
        return None
    adjtimex = ctypes.CDLL(None, use_errno=True).adjtimex
    adjtimex.argtypes, adjtimex.restype = [ctypes.POINTER(_Timex)], ctypes.c_int
    return lambda reading: adjtimex(ctypes.byref(reading))


_ADJTIMEX = _libc_adjtimex()


def kernel_clock_evidence(
    *,
    adjtimex: Callable[[_Timex], int] | None = _ADJTIMEX,
    elapsed: Callable[[], float] | None = _DEFAULT_ELAPSED,
) -> ClockEvidence | None:
    """The Linux kernel's clock and its own bound on its error, read with
    adjtimex(2); None when the kernel says that the clock is not synchronised,
    or where there is no such kernel."""
    if adjtimex is None or elapsed is None:
        return None
    # A zeroed `modes` sets nothing, and needs no privilege.
    reading = _Timex()
    acquired_at = elapsed()
    state = adjtimex(reading)
    took = elapsed() - acquired_at
    if state not in _KERNEL_STATES or reading.status & (_STA_UNSYNC | _STA_CLOCKERR):
        return None
    subsecond = 1e-9 if reading.status & _STA_NANO else 1e-6
    return ClockEvidence(
        utc_at_acquisition=reading.time_sec + reading.time_usec * subsecond,
        # `offset` is the part of the last correction not yet applied. The
        # clock was read at some moment of `took`.
        error_bound=reading.maxerror * 1e-6 + abs(reading.offset) * subsecond + took,
        acquired_at=acquired_at,
        drift_bound=_KERNEL_DRIFT,
        provenance="the kernel's synchronised clock",
    )


def kernel_clock_report(*, adjtimex: Callable[[_Timex], int] | None = _ADJTIMEX) -> str:
    """What the kernel says of its clock, for an operator."""
    if adjtimex is None or _DEFAULT_ELAPSED is None:
        return "not trusted: only a 64-bit Linux kernel's clock is"
    reading = _Timex()
    ctypes.set_errno(0)
    state = adjtimex(reading)
    if state < 0:
        code = ctypes.get_errno()
        return f"not trusted: adjtimex failed ({errno.errorcode.get(code, code)})"
    said = (
        f"adjtimex state {state}, status {reading.status:#x}, "
        f"maxerror {reading.maxerror} us"
    )
    clock = QualifiedClock(
        evidence=lambda: kernel_clock_evidence(adjtimex=adjtimex),
        ceiling=KERNEL_CLOCK_CEILING,
    )
    return f"{'trusted' if clock() else 'not trusted'}: {said}"


def _interval(
    evidence: ClockEvidence | None, now: float, ceiling: float
) -> TimeInterval | None:
    """The complete interval from this evidence now, or None if it is invalid."""
    uncertainty = _uncertainty(evidence, now)
    if evidence is None or uncertainty is None or uncertainty > ceiling:
        return None
    middle = evidence.utc_at_acquisition + (now - evidence.acquired_at)
    if not _finite(middle):
        return None
    try:
        center = datetime.fromtimestamp(middle, timezone.utc)
        spread = timedelta(seconds=uncertainty)
        return TimeInterval(center - spread, center + spread, evidence.provenance)
    except (ValueError, OverflowError, OSError):
        return None


def _finite(value: float | None) -> bool:
    return isinstance(value, (int, float)) and math.isfinite(value)


def _uncertainty(evidence: ClockEvidence | None, now: float) -> float | None:
    """The bound now: the acquired bound plus its growth since; None if invalid."""
    if evidence is None:
        return None
    if not all(
        _finite(value)
        for value in (
            evidence.utc_at_acquisition,
            evidence.error_bound,
            evidence.acquired_at,
            evidence.drift_bound,
        )
    ):
        return None
    if (
        evidence.error_bound < 0
        or evidence.drift_bound < 0
        or evidence.acquired_at > now
    ):
        return None
    bound = evidence.error_bound + (now - evidence.acquired_at) * evidence.drift_bound
    return bound if _finite(bound) else None
