"""Certificate registration facts, staged policy and bounded observation counts.

Acquisition and freshness belong to the registry SDK and request pipeline. A
registration result never waives request proof, signature or other authority
checks. This owner decides only the staged registration requirement.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field
from enum import StrEnum

from awid.team_certificate import (
    TeamCertificateStanding,
    evaluate_team_certificate_standing,
)
from fastapi import HTTPException
from prometheus_client import Counter
from starlette.requests import Request

from aweb.team_scope import member_team_scope


class RegistrationState(StrEnum):
    REGISTERED = "registered"
    UNREGISTERED = "unregistered"
    UNAVAILABLE = "unavailable"


_REGISTRATION_OBSERVATIONS = Counter(
    "aweb_certificate_registration_observations_total",
    "Certificate registration observations by outcome.",
    ("outcome",),
)


@dataclass(frozen=True, kw_only=True)
class CertificateRegistrationObservation:
    """Known registry registrations or a distinct failed acquisition.

    Scope errors are invalid authority, never an empty list or measurement
    unavailability. IDs are snapshotted and are never exported as metric labels.
    """

    team_id: str
    registered_certificate_ids: Collection[str] | None
    unavailable_cause: Exception | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        member_team_scope(self.team_id)
        known = self.registered_certificate_ids
        cause = self.unavailable_cause
        if (known is None) == (cause is None):
            raise ValueError("Provide known registrations or an unavailability cause")
        if cause is not None and not isinstance(cause, Exception):
            raise TypeError(
                "Registration unavailability must retain its exception cause"
            )
        if known is not None:
            if isinstance(known, (str, bytes)) or not isinstance(known, Collection):
                raise TypeError("Registered certificate IDs must be a collection")
            if any(not isinstance(value, str) or not value.strip() for value in known):
                raise ValueError("Registered certificate IDs must be nonempty strings")
            object.__setattr__(self, "registered_certificate_ids", frozenset(known))


@dataclass(frozen=True, kw_only=True)
class RegistrationDecision:
    """Disposition of this requirement alone, not whole-request admission."""

    state: RegistrationState
    unavailable_cause: Exception | None = field(default=None, repr=False, compare=False)

    @property
    def allows_registration(self) -> bool:
        standing = evaluate_team_certificate_standing(
            revoked=False,
            registered=self.state is RegistrationState.REGISTERED,
        )
        return standing is TeamCertificateStanding.ACTIVE


def evaluate_certificate_registration(
    *,
    observation: CertificateRegistrationObservation,
    certificate_id: str,
) -> RegistrationDecision:
    """Apply the rule in docs/aweb-sot.md, Certificate registration.

    Registration is always required. Unavailable evidence stays unknown
    instead of becoming an empty registry, and adapters retain distinct
    unavailable and unregistered refusals.
    """
    if not isinstance(certificate_id, str) or not certificate_id.strip():
        raise ValueError("A certificate ID is required for registration evaluation")
    known = observation.registered_certificate_ids
    if known is None:
        state = RegistrationState.UNAVAILABLE
    elif certificate_id in known:
        state = RegistrationState.REGISTERED
    else:
        state = RegistrationState.UNREGISTERED
    return RegistrationDecision(
        state=state, unavailable_cause=observation.unavailable_cause
    )


def record_certificate_registration(
    request: Request | None,
    *,
    observation: CertificateRegistrationObservation,
    certificate_id: str,
) -> RegistrationDecision:
    """Count each registration outcome once per request/certificate/disposition.

    No team, certificate ID, key, signature or raw target becomes a metric label.
    """
    decision = evaluate_certificate_registration(
        observation=observation, certificate_id=certificate_id
    )
    counted = None
    if request is not None:
        counted = getattr(
            request.state, "certificate_registration_observations_counted", None
        )
        if counted is None:
            counted = request.state.certificate_registration_observations_counted = (
                set()
            )
    key = (observation.team_id, certificate_id, decision.state)
    if counted is None or key not in counted:
        if counted is not None:
            counted.add(key)
        _REGISTRATION_OBSERVATIONS.labels(outcome=decision.state.value).inc()
    return decision


async def observe_certificate_registrations(
    *,
    registry_client,
    team_id: str,
) -> CertificateRegistrationObservation:
    """Acquire the registration snapshot shared by one standing check or batch.

    SDK cache and freshness remain with registered_certificates.
    Invalid authority scope is rejected before acquisition, never counted as
    an unavailable observation. Adapters retain their existing wire outcomes.
    """
    from aweb.team_registry import registered_certificates

    member_team_scope(team_id)
    try:
        # The complete-list cache is shared with signature-verified miss
        # refreshes.
        registered = await registered_certificates(registry_client, team_id)
    except HTTPException as exc:
        if exc.status_code < 500:
            raise
        return CertificateRegistrationObservation(
            team_id=team_id,
            registered_certificate_ids=None,
            unavailable_cause=exc,
        )
    return CertificateRegistrationObservation(
        team_id=team_id,
        registered_certificate_ids=registered,
    )
