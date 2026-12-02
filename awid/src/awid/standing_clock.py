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

import math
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

    With no time-owner evidence source, the production default until a source
    profile is chosen, or with no suspend-inclusive elapsed clock, it is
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
