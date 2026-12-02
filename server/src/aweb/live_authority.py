"""Live registry evidence for an act that creates authority.

docs/team-auth-envelope-v2.md, "Ordinary member standing": connect, grant
mint, app installation and approval use their existing request contract and
a live check with the owners of the facts they rely on at each decision. The
request verifier reads that evidence live (EvidenceMode.FRESH) and records it
here with its scope and the elapsed time of its first registry request.
Each act's final locked use refuses evidence 30 seconds old or older; no
registry call is made under a lock.
"""

from __future__ import annotations

import math
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import HTTPException

# The maximum age of live evidence at its final use, independent of feed
# age, request skew and cached-evidence windows.
LIVE_AUTHORITY_MAX_AGE_SECONDS = 30.0

LIVE_AUTHORITY_EXPIRED = "live_authority_expired"


def _suspend_inclusive_clock() -> Callable[[], float] | None:
    """An elapsed clock that keeps counting while the host is suspended."""
    if hasattr(time, "CLOCK_BOOTTIME"):
        return lambda: time.clock_gettime(time.CLOCK_BOOTTIME)
    if sys.platform == "darwin":
        # Darwin's CLOCK_MONOTONIC counts sleep; its uptime clocks do not.
        return lambda: time.clock_gettime(time.CLOCK_MONOTONIC)
    return None


_ELAPSED = _suspend_inclusive_clock()


def elapsed() -> float:
    """Elapsed seconds that cover any wait, suspend included.

    NaN where the host has no such clock: no age check passes, so continuity
    that cannot be shown refuses.
    """
    return _ELAPSED() if _ELAPSED is not None else math.nan


def observation_started() -> float:
    """The elapsed time a live observation makes its first registry request."""
    return elapsed()


@dataclass(frozen=True)
class LiveAuthority:
    """One live observation of a member's team key, certificate revocation
    and identity binding.

    ``acquired_at`` is the elapsed time before the first registry request
    the observation made, so its age covers every live read it holds. The
    member's ID-chain status is not part of it: that keeps its cached owner
    (docs/id-certificates.md R-1).
    """

    team_id: str
    did_key: str
    certificate_id: str
    team_did_key: str
    did_aw: str
    address: str
    acquired_at: float

    def require_current(self) -> None:
        """Refuse, before any effect commits, evidence that is not provably
        younger than the bound."""
        age = elapsed() - self.acquired_at
        if not 0 <= age < LIVE_AUTHORITY_MAX_AGE_SECONDS:
            raise HTTPException(status_code=503, detail=LIVE_AUTHORITY_EXPIRED)
