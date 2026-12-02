"""The verifier's qualified clock for member standing.

FeedView.admit refuses without a qualified time. A qualified time is an
interval [earliest, latest] known to contain true UTC: admission needs the
whole interval inside the statement's window (docs/awid-sot.md, "Registry
revocation feed"). QualifiedClock builds it from the deployment's time owner's
evidence and the wall clock, and fails closed when that evidence is absent,
unbounded or older than a detected fault.
"""

from __future__ import annotations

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
    """One observation from the deployment's time owner.

    ``error_bound`` is the complete bound, in seconds, between the system
    clock and UTC when the evidence was acquired; ``acquired_at`` is the
    monotonic time of that acquisition; ``drift_bound`` is how much the bound
    may grow per second since. Reading the same evidence again does not
    restart its growth.
    """

    error_bound: float
    acquired_at: float
    drift_bound: float
    provenance: str


class QualifiedClock:
    """The verifier's UTC interval, or None when it cannot be shown sound.

    With no time-owner evidence source, the production default until a
    source profile is chosen, it is never qualified. Missing, invalid or
    over-ceiling evidence, or a step (wall time moving apart from the
    monotonic clock beyond the tolerance), is a fault. A fault holds until
    evidence acquired after it arrives; the read that detects a fault never
    clears it.
    """

    def __init__(
        self,
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        evidence: Callable[[], ClockEvidence | None] | None = None,
        ceiling: float | None = None,
        step_tolerance: float = 0.5,
    ) -> None:
        self._wall = wall
        self._monotonic = monotonic
        self._evidence = evidence
        self._ceiling = ceiling
        self._step_tolerance = step_tolerance
        self._lock = threading.Lock()
        self._baseline: float | None = None
        self._fault_at: float | None = None

    def __call__(self) -> TimeInterval | None:
        if self._evidence is None or self._ceiling is None:
            return None
        evidence = self._evidence()
        wall, monotonic = self._wall(), self._monotonic()
        offset = wall - monotonic
        with self._lock:
            uncertainty = _uncertainty(evidence, monotonic)
            if evidence is None or uncertainty is None or uncertainty > self._ceiling:
                self._fault_at = monotonic
                return None
            if (
                self._fault_at is None
                and self._baseline is not None
                and abs(offset - self._baseline) > self._step_tolerance
            ):
                self._fault_at = monotonic
                return None
            if self._fault_at is not None:
                if evidence.acquired_at <= self._fault_at:
                    return None
                self._fault_at = None
                self._baseline = offset
            if self._baseline is None:
                self._baseline = offset
        middle = datetime.fromtimestamp(wall, timezone.utc)
        spread = timedelta(seconds=uncertainty)
        return TimeInterval(middle - spread, middle + spread, evidence.provenance)


def _uncertainty(evidence: ClockEvidence | None, monotonic: float) -> float | None:
    """The bound now: the acquired bound plus its growth since; None if invalid."""
    if evidence is None:
        return None
    if (
        evidence.error_bound < 0
        or evidence.drift_bound < 0
        or evidence.acquired_at > monotonic
    ):
        return None
    return (
        evidence.error_bound + (monotonic - evidence.acquired_at) * evidence.drift_bound
    )
