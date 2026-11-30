"""Member admission requires a creator-signed position in the identity tree.

The service's construction fixes the policy (aweb.api.create_app): a hosted,
library-mode service requires the shared verifier's valid agent result at
every member write; a standalone service keeps genuine implicit local
onboarding, chainless in the reserved namespace ``local`` only. The writers
apply it inside their transaction, after their last lock wait, so a direct
call is held to the same rule as an HTTP request.
"""

from __future__ import annotations

import logging
from time import monotonic
from enum import StrEnum
from types import MappingProxyType
from typing import NoReturn

from awid.id_certificates import status_cache_mode
from awid.identity_observation import (
    IdentityKind,
    IdentityKindObservation,
    unverified_kind,
)

logger = logging.getLogger(__name__)

IMPLICIT_LOCAL_NAMESPACE = "local"


class MemberAdmission(StrEnum):
    """Which member writes need a verified creator chain."""

    CREATOR_CHAIN = "creator_chain"
    IMPLICIT_LOCAL = "implicit_local"


class MemberChainRefusal(Exception):
    """A member write refused for its identity chain; nothing was written."""

    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code


def _team_namespace(team_id: str) -> str:
    return team_id.split(":", 1)[1] if ":" in team_id else ""


def require_member_chain(
    admission: MemberAdmission,
    observation: IdentityKindObservation | None,
    *,
    team_id: str,
    did_key: str,
    did_aw: str,
) -> None:
    """Refuse a member write unless the exact member's chain verifies now.

    Call after the last lock wait and before the write. The observation must be
    the verifier's own result for this did_key and did_aw, and its evidence age
    is rechecked here, so evidence that aged out during a lock wait is
    unavailable, not admitted.
    """
    if type(admission) is not MemberAdmission:
        raise TypeError("Pass a MemberAdmission policy")
    if (
        admission is MemberAdmission.IMPLICIT_LOCAL
        and _team_namespace(team_id) == IMPLICIT_LOCAL_NAMESPACE
    ):
        return
    if observation is None:
        _refuse(403, "member_chain_required", team_id, "no chain evidence")
    if (
        not isinstance(observation, IdentityKindObservation)
        or observation.did_key != did_key
        or observation.did_aw != (did_aw or "")
    ):
        _refuse(403, "member_chain_subject_mismatch", team_id, "another subject")
    result = observation.result
    if result["outcome"] == "unavailable":
        _refuse(503, "member_chain_unavailable", team_id, result["reason"])
    if result["identity_valid"] is not True:
        code = (
            "member_chain_required"
            if result["reason"] in ("legacy_no_chain", "unregistered_identity")
            else result["reason"]
        )
        _refuse(403, code, team_id, result["reason"])
    # A verified person keeps its existing eligibility checks (for_human,
    # personhood); an agent needs exactly the agent kind.
    if observation.kind not in (IdentityKind.AGENT, IdentityKind.HUMAN):
        _refuse(403, "member_chain_not_agent", team_id, str(result["kind"]))
    if status_cache_mode(_elapsed_age(observation)) == "unavailable":
        _refuse(503, "member_chain_unavailable", team_id, "evidence aged out")


def _elapsed_age(observation: IdentityKindObservation) -> float | None:
    """Source age at acquisition plus the time this process has held it."""
    if observation.captured_at is None:
        return None
    held = monotonic() - observation.captured_at
    return (observation.evidence_age_seconds or 0.0) + held


def _refuse(status_code: int, code: str, team_id: str, reason: str) -> NoReturn:
    logger.warning(
        "Member admission refused: team=%s code=%s reason=%s", team_id, code, reason
    )
    raise MemberChainRefusal(status_code, code)


def unavailable_observation(did_key: str, did_aw: str) -> IdentityKindObservation:
    """The verifier's result when its evidence could not be obtained."""
    return IdentityKindObservation(
        did_key,
        did_aw or "",
        MappingProxyType(unverified_kind("evidence_unavailable")),
        None,
        monotonic(),
    )
