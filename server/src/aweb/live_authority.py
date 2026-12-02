"""Live registry evidence for an act that creates authority.

docs/team-auth-envelope-v2.md, "Ordinary member standing": connect, grant
mint, app installation and approval use their existing request contract and
a live check with the owners of the facts they rely on at each decision. The
request verifier reads that evidence live (EvidenceMode.FRESH) and records it
here with its scope and the monotonic time of its first registry request.
Each act's final locked use refuses evidence older than the bound; no
registry call is made under a lock.
"""

from __future__ import annotations

from dataclasses import dataclass
from time import monotonic

from fastapi import HTTPException

LIVE_AUTHORITY_MAX_AGE_SECONDS = 30.0

LIVE_AUTHORITY_EXPIRED = "live_authority_expired"


def observation_started() -> float:
    """The monotonic time a live observation makes its first registry request."""
    return monotonic()


@dataclass(frozen=True)
class LiveAuthority:
    """One live observation of a member's certificate and identity facts.

    ``acquired_at`` is the monotonic time of the first registry request the
    observation made, so its age covers every read it relies on.
    """

    team_id: str
    did_key: str
    certificate_id: str
    team_did_key: str
    did_aw: str
    address: str
    acquired_at: float

    def require_current(self) -> None:
        """Refuse, before any effect commits, evidence past its age bound."""
        if monotonic() - self.acquired_at > LIVE_AUTHORITY_MAX_AGE_SECONDS:
            raise HTTPException(status_code=503, detail=LIVE_AUTHORITY_EXPIRED)
