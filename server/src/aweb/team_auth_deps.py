"""FastAPI dependencies for team certificate authentication.

Provides TeamIdentity — the authenticated context for all routes
in the team-based architecture. Every authenticated endpoint resolves
a TeamIdentity from the request's certificate headers.
"""

from __future__ import annotations

import asyncio
from types import MappingProxyType
import logging
from uuid import UUID
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any, NamedTuple

from awid.dns_auth import enforce_timestamp_skew, parse_didkey_auth, require_timestamp
from awid.id_certificates import IDCertificateError, verify_id_chain
from awid.signing import verify_did_key_signature
from awid.team_certificate import (
    TeamCertificateError,
    decode_team_certificate,
    verify_team_certificate_claims,
)
from fastapi import Depends, HTTPException, Request
from pgdbm import AsyncDatabaseManager, TransactionManager
from prometheus_client import Counter

from aweb.application_state import application_registry_client
from aweb.audit import AuditActor, is_operator_audit_request, set_verified_audit_actor
from aweb.auth_context import (
    GRANT_SCOPE_ANY,
    GRANT_SCOPES,
    MessagingAuth,
    TeamIdentity,
    has_verified_team_certificate,
)
from aweb.auth_metrics import count_legacy_request_auth
from aweb.certificate_auth import certificate_team_scope
from aweb.certificate_evidence import EvidenceMode
from aweb.certificate_registration import (
    RegistrationDecision,
    RegistrationState,
    configured_registration_mode,
)
from aweb.live_authority import LiveAuthority, observation_started
from aweb.connection_scope import request_memo
from aweb.deps import get_db
from awid.identity_observation import IdentityKindObservation
from aweb.id_chain_auth import (
    LiveStatus,
    authenticate_id_chain,
    read_id_chain_header,
    selected_id_registry,
    stored_id_chain,
)
from aweb.identity_address import AddressResolution, AddressResolutionState
from aweb.identity_binding import (
    BindingFallback,
    IdentityBinding,
    refresh_projection_binding,
    verify_identity_binding,
)
from aweb.identity_scope import normalize_identity_scope
from aweb.member_team_key import (
    CURRENT_MEMBERSHIP_REQUIRED_DETAIL,
    CertificateStanding,
    CertificateStandingState,
    CurrentMembershipRequired,
    MemberProjection,
    MemberReadLock,
    current_member,
    member_row_active,
    read_certificate_standings,
    read_member_projection,
    read_member_with_overlay,
)
from aweb.request_body import request_body_sha256
from aweb.service_errors import (
    CurrentMembershipRefusal,
    IdentityBindingCode,
    IdentityBindingError,
)
from aweb.answering_person import require_answering_person
from aweb.config import require_member_standing
from aweb.standing_admission import (
    admit_member_standing,
    recheck_member_standing,
    require_bound_row,
    standing_unavailable,
)
from aweb.team_auth import certificate_refusal, project_verified_team_certificate
from aweb.team_auth_envelope import team_auth_signature_payload
from aweb.team_key_pins import AdmittedTeamKeys
from aweb.team_registry import (
    fresh_certificate_status,
    native_database_manager as _aweb_db,
)
from aweb.team_registry import (
    request_auth_audiences as _team_auth_allowed_audiences,
)
from aweb.team_registry import (
    resolve_team_key as _resolve_team_key,
)

logger = logging.getLogger(__name__)
_ADMITTED_MEMBER = "aweb.admitted_member"
_OPTIONAL_IDENTITY_EVIDENCE_SECONDS = 2.0
_IDENTITY_EVIDENCE_FALLBACKS = Counter(
    "aweb_identity_evidence_fallbacks_total",
    "Admitted certificate requests that used the optional identity evidence fallback.",
    ("reason",),
)


class IdentityEvidencePolicy(StrEnum):
    """Acquisition of identity evidence after certificate authority is verified."""

    ENFORCE = "enforce"
    PREFER_LIVE = "prefer_live"


class _IdentityEvidenceFallback(StrEnum):
    ADDRESS_MISSING = "address_missing"
    UNAVAILABLE = "unavailable"
    TIMED_OUT = "timed_out"
    CHAIN_UNAVAILABLE = "chain_unavailable"


def _clear_live_identity_evidence(request: Request) -> None:
    request.state.identity_kind = None
    request.state.id_chain = None
    request.state.id_chain_result = None


def _require_compatible_chain_claim(
    request: Request, *, did_key: str, did_aw: str
) -> None:
    """Reject a malformed or mismatched claim when live ancestry is unavailable."""
    try:
        chain = read_id_chain_header(request)
    except IDCertificateError as exc:
        raise HTTPException(status_code=403, detail=exc.code) from exc
    if chain is not None:
        check = verify_id_chain(
            chain,
            subject={"id": did_aw or did_key, "did_key": did_key},
            evidence=None,
        )
        if check["outcome"] != "unavailable":
            raise HTTPException(status_code=403, detail=check["reason"])


async def _prefer_live_identity_evidence(
    request: Request,
    *,
    did_key: str,
    did_aw: str | None,
    address: str | None,
    deadline: float,
) -> tuple[
    IdentityBinding, IdentityBindingError | None, _IdentityEvidenceFallback | None
]:
    if (did_aw is not None and not isinstance(did_aw, str)) or (
        address is not None and not isinstance(address, str)
    ):
        raise IdentityBindingError(IdentityBindingCode.MISMATCH)
    did_aw, address = (did_aw or "").strip(), (address or "").strip()
    try:
        binding = await verify_identity_binding(
            request,
            did_key=did_key,
            did_aw=did_aw,
            address=address,
            require_registered_did=True,
            fallback_deadline=deadline,
        )
    except BindingFallback as exc:
        refusal = exc
        fallback = _IdentityEvidenceFallback(exc.reason.value)
    else:
        try:
            chain_result = await authenticate_id_chain(
                request,
                binding,
                allow_unavailable=True,
                deadline=deadline,
            )
        except TimeoutError:
            _require_compatible_chain_claim(
                request, did_key=did_key, did_aw=binding.did_aw
            )
            _clear_live_identity_evidence(request)
            return (
                replace(binding, fresh_observation=False),
                None,
                _IdentityEvidenceFallback.TIMED_OUT,
            )
        if chain_result["outcome"] == "unavailable":
            _require_compatible_chain_claim(
                request, did_key=did_key, did_aw=binding.did_aw
            )
            return (
                replace(binding, fresh_observation=False),
                None,
                _IdentityEvidenceFallback.CHAIN_UNAVAILABLE,
            )
        return binding, None, None

    _require_compatible_chain_claim(request, did_key=did_key, did_aw=did_aw)
    _clear_live_identity_evidence(request)
    return IdentityBinding(did_key=did_key), refusal, fallback


def _superseded_team_key() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "code": "team_key_not_current",
            "message": "The team certificate is under a superseded team key",
        },
    )


class _MemberCredential(NamedTuple):
    team_id: str
    did_key: str
    certificate_id: str
    team_key: str


@dataclass(frozen=True)
class TeamMemberSnapshot:
    """The native member and optional host facts read together for one verified request."""

    member: MemberProjection | None
    host_row: Mapping[str, Any] | None
    _credential: _MemberCredential = field(repr=False)
    _request_state: dict[str, Any] | None = field(repr=False, compare=False)
    _memo: dict[str, Any] | None = field(repr=False, compare=False)
    _overlay_sql: str | None = field(repr=False)
    _identity_evidence: IdentityEvidencePolicy = field(repr=False)

    def _require_current_member(self) -> MemberProjection:
        row = self.member
        if row is None or not current_member(
            row, checked_key=self._credential.team_key
        ):
            raise CurrentMembershipRequired()
        return row


@dataclass(frozen=True)
class ResolvedTeamMembership:
    identity: TeamIdentity
    snapshot: TeamMemberSnapshot


@dataclass(frozen=True)
class _AdmittedMember:
    request_state: dict[str, Any] | None
    member: MemberProjection
    credential: _MemberCredential
    registry_client: Any
    standing: CertificateStanding | None


def _admitted_member(request: Request) -> _AdmittedMember | None:
    memo = request_memo()
    if memo is None or (admitted := memo.get(_ADMITTED_MEMBER)) is None:
        return None
    return admitted if admitted.request_state is request.scope.get("state") else None


def admitted_certificate_standing(
    request: Request,
    registry_client,
    *,
    team_id: str,
    certificate_id: str,
    team_key: str,
) -> CertificateStanding | None:
    """Use standing for the same admitted issuer on an authenticated display read."""
    admitted = _admitted_member(request)
    if (
        admitted is not None
        and admitted.registry_client is registry_client
        and admitted.credential.team_id == team_id
        and admitted.credential.team_key == team_key
        and admitted.credential.certificate_id == certificate_id
        and admitted.member["certificate_id"] == certificate_id
    ):
        return admitted.standing
    return None


def admitted_member_projection(
    request: Request,
    identity: TeamIdentity | MessagingAuth,
) -> MemberProjection | None:
    """Return the exact certificate member admitted within this open request."""
    if identity.grant is not None or not has_verified_team_certificate(identity):
        return None
    admitted = _admitted_member(request)
    if admitted is None:
        return None
    member = admitted.member
    if (
        member["team_id"] == identity.team_id
        and str(member["agent_id"]) == identity.agent_id
        and member["did_key"] == identity.did_key
        and identity.certificate_id
        and member["certificate_id"] == identity.certificate_id
        and identity.verified_team_did_key
        and member["accepted_team_did_key"] == identity.verified_team_did_key
    ):
        return member
    return None


def _snapshot_credential(cert_info: dict) -> _MemberCredential:
    return _MemberCredential(
        cert_info["team_id"],
        cert_info["did_key"],
        (cert_info.get("certificate_id") or "").strip(),
        str(cert_info.get("verified_team_did_key") or "").strip(),
    )


async def read_team_member_snapshot(
    db: AsyncDatabaseManager,
    cert_info: dict,
    *,
    request: Request,
    overlay_sql: str | None = None,
) -> TeamMemberSnapshot:
    """Read once after certificate verification, before host route policy.

    Pass a database manager outside any transaction. This read uses one MVCC
    snapshot without row locks and returns host facts even if the native member
    is absent. Acceptance writes take their own locks and recheck the snapshot.
    """
    if isinstance(db, TransactionManager):
        raise ValueError(
            "A request member snapshot requires a database manager outside a transaction"
        )
    return await _read_team_member_snapshot(
        db,
        _snapshot_credential(cert_info),
        request,
        overlay_sql,
        MemberReadLock.NONE,
        identity_evidence=cert_info.get(
            "_identity_evidence", IdentityEvidencePolicy.ENFORCE
        ),
    )


async def _read_team_member_snapshot(
    db,
    credential: _MemberCredential,
    request: Request | None,
    overlay_sql: str | None,
    read_lock: MemberReadLock,
    *,
    identity_evidence: IdentityEvidencePolicy,
) -> TeamMemberSnapshot:
    team_id, did_key, certificate_id, _ = credential
    host_row = None
    if overlay_sql is None:
        member = await read_member_projection(
            db, team_id=team_id, did_key=did_key, read_lock=read_lock
        )
    else:
        member, host_row = await read_member_with_overlay(
            db,
            team_id=team_id,
            did_key=did_key,
            certificate_id=certificate_id,
            read_lock=read_lock,
            overlay_sql=overlay_sql,
        )
    return TeamMemberSnapshot(
        member=member,
        host_row=host_row,
        _credential=credential,
        _request_state=request.scope.setdefault("state", {})
        if request is not None
        else None,
        _memo=request_memo(),
        _overlay_sql=overlay_sql,
        _identity_evidence=identity_evidence,
    )


def _changes_certificate(
    row: MemberProjection, certificate_id: str, team_key: str
) -> bool:
    return bool(certificate_id) and (
        certificate_id != (row.get("certificate_id") or "").strip()
        or team_key != (row.get("accepted_team_did_key") or "").strip()
    )


async def resolve_team_identity(
    db: AsyncDatabaseManager,
    cert_info: dict,
    *,
    request: Request | None = None,
) -> TeamIdentity:
    """Resolve only the identity for callers that do not need the snapshot."""
    return (await resolve_team_membership(db, cert_info, request=request)).identity


async def resolve_team_membership(
    db: AsyncDatabaseManager,
    cert_info: dict,
    *,
    request: Request | None = None,
    snapshot: TeamMemberSnapshot | None = None,
    before_write: Callable[[TeamMemberSnapshot], None] | None = None,
) -> ResolvedTeamMembership:
    """Resolve a TeamIdentity and member snapshot from verified certificate info.

    Looks up the agent row by (team_id, did_key). The agent must
    already exist (created via POST /v1/connect).

    Args:
        db: The aweb database manager.
        cert_info: Verified certificate fields and native standing evidence.
        snapshot: Native member snapshot for this credential in the same ASGI request.
            When supplied, pass a database manager outside any transaction.
        before_write: Host policy check on the UPDATE reread, without I/O.

    Returns:
        The accepted identity and the native snapshot it used.

    Raises:
        CurrentMembershipRequired: If the native member is absent, deleted,
            inactive, or the certificate's verified team key is no longer current.
    """
    credential = _snapshot_credential(cert_info)
    identity_evidence = cert_info.get(
        "_identity_evidence", IdentityEvidencePolicy.ENFORCE
    )
    team_id, did_key, presented_certificate_id, verified_team_did_key = credential
    if snapshot is not None and isinstance(db, TransactionManager):
        raise ValueError(
            "A request member snapshot requires a database manager outside a transaction"
        )
    if snapshot is not None and (
        request is None
        or snapshot._request_state is not request.scope.setdefault("state", {})
        or snapshot._credential != credential
        or snapshot._identity_evidence is not identity_evidence
        or (snapshot._memo is not None and snapshot._memo is not request_memo())
    ):
        raise ValueError(
            "Member snapshot belongs to a different request or certificate"
        )

    binding = cert_info.get("identity_binding")
    binding_refusal = cert_info.get("_identity_binding_refusal")
    fallback = cert_info.get("_identity_evidence_fallback")
    binding_did_aw = cert_info.get("member_did_aw") or ""
    read_native_snapshot = False
    # A host that already read this member's agent row while verifying the
    # same request passes it as cert_info["agent_row"]; it is used only for the
    # exact (team_id, did_key) this certificate verified.
    if snapshot is not None:
        row = snapshot.member
    else:
        row = cert_info.get("agent_row")
        if isinstance(row, dict):
            try:
                row = MemberProjection.from_row(row)
            except ValueError:
                # A partial row cannot answer native eligibility. Read the missing
                # authority facts through their owner, without inventing NULL values.
                logger.warning(
                    "Invalid host member snapshot; reading the canonical native projection",
                    exc_info=True,
                )
                row = None
        if not (
            isinstance(row, MemberProjection)
            and row["team_id"] == team_id
            and row["did_key"] == did_key
        ):
            if (
                request is not None
                and cert_info.get("agent_row") is None
                and isinstance(binding, IdentityBinding)
                and not binding.fresh_observation
                and not isinstance(db, TransactionManager)
            ):
                # Cached binding evidence lets the request use one native read.
                snapshot = await _read_team_member_snapshot(
                    db,
                    credential,
                    request,
                    None,
                    MemberReadLock.NONE,
                    identity_evidence=identity_evidence,
                )
                row = snapshot.member
                read_native_snapshot = True
            else:
                row = await read_member_projection(db, team_id=team_id, did_key=did_key)

    if not row or row["deleted_at"] is not None:
        raise CurrentMembershipRequired(
            f"Agent not connected: no agent with did_key {did_key[:20]}... in team {team_id}. "
            + CURRENT_MEMBERSHIP_REQUIRED_DETAIL
        )

    if not member_row_active(row):
        raise CurrentMembershipRequired()

    # Only the key checked by the certificate verifier may reaccept a member.
    # A stored accepted key is attribution, not a substitute for that proof.
    if not verified_team_did_key:
        raise CurrentMembershipRequired()

    if cert_info.get("live_authority") is None:
        # A removed person's agents stop being accepted (aweb-aegm.24). The
        # person is on the member row this request already read.
        if request is not None:
            await require_answering_person(
                request,
                db,
                row=row,
                certificate_id=presented_certificate_id,
                member_did_aw=cert_info.get("verified_member_did_aw") or "",
            )
        elif row["answers_to_certificate_id"]:
            # Without a request there is no registry to ask about the person.
            raise CurrentMembershipRequired()

    if not isinstance(binding, IdentityBinding):
        binding = IdentityBinding()
        if request is not None:
            binding = await verify_identity_binding(
                request,
                did_key=did_key,
                did_aw=cert_info.get("member_did_aw") or "",
                address=cert_info.get("member_address") or "",
            )
    if (
        binding_refusal is None
        and request is not None
        and not binding.did_aw
        and (row.get("did_aw") or row.get("address"))
    ):
        # A claimless certificate cannot inherit stored global identity
        # metadata without independently proving that row's exact binding.
        binding_did_aw = row["did_aw"] or ""
        if identity_evidence is IdentityEvidencePolicy.PREFER_LIVE:
            binding, binding_refusal, fallback = await _prefer_live_identity_evidence(
                request,
                did_key=did_key,
                did_aw=binding_did_aw,
                address=row["address"] or "",
                deadline=cert_info["_identity_evidence_deadline"],
            )
        else:
            binding = await verify_identity_binding(
                request,
                did_key=did_key,
                did_aw=binding_did_aw,
                address=row["address"] or "",
            )
            # The certificate did not claim this stored did:aw, so its tree
            # status has not been checked yet; an enrolled omission is not a
            # legacy success (id-certificates.md §5).
            await authenticate_id_chain(request, binding)
        if read_native_snapshot:
            # When a stored claim needs independent evidence, recheck the
            # member after that observation, just like the preflight path.
            snapshot = None
    # identity.md:807-811: later grants must retain the exact certificate that
    # this verified request makes current for its subject.
    # Unchanged admission uses the committed member and team key visible in
    # one statement. A concurrent rotation or removal may commit afterward.
    # Acceptance and binding writes reread under their locks, including when
    # a host supplied a snapshot or the verified key came from the request memo.
    changed = _changes_certificate(row, presented_certificate_id, verified_team_did_key)
    if not binding.fresh_observation and (not changed or binding_refusal is not None):
        if snapshot is None:
            snapshot = await _read_team_member_snapshot(
                db,
                credential,
                request,
                None,
                MemberReadLock.NONE,
                identity_evidence=identity_evidence,
            )
        row = snapshot._require_current_member()
        changed = _changes_certificate(
            row, presented_certificate_id, verified_team_did_key
        )

    if binding_refusal is None and (binding.fresh_observation or changed):
        overlay_sql = snapshot._overlay_sql if snapshot is not None else None
        async with db.transaction() as tx:
            snapshot = await _read_team_member_snapshot(
                tx,
                credential,
                request,
                overlay_sql,
                MemberReadLock.UPDATE,
                identity_evidence=identity_evidence,
            )
            row = snapshot._require_current_member()
            # The UPDATE lock may have waited: re-decide standing at its end.
            await recheck_request_standing(request, tx, agent_id=row["agent_id"])
            update_certificate = _changes_certificate(
                row, presented_certificate_id, verified_team_did_key
            )
            if before_write is not None and (
                binding.fresh_observation or update_certificate
            ):
                before_write(snapshot)
            await refresh_projection_binding(
                tx, agent_id=row["agent_id"], did_key=did_key, binding=binding
            )
            if update_certificate:
                await tx.execute(
                    # An ordinary request cannot fill standing evidence; the
                    # replacement credential needs a live connect.
                    "UPDATE {{tables.agents}} SET certificate_id = $2, accepted_team_did_key = $3, "
                    "standing_certificate_sha256 = NULL, standing_issuer = NULL, "
                    "standing_did_aw = NULL, standing_address = NULL, "
                    "standing_identity_issuer = NULL, standing_id_chain = NULL, "
                    "standing_id_chain_result = NULL, standing_id_certificate_sha256 = NULL, "
                    "standing_id_did_key = NULL, standing_id_handle = NULL "
                    "WHERE agent_id = $1",
                    row["agent_id"],
                    presented_certificate_id,
                    verified_team_did_key,
                )
            if binding.fresh_observation or update_certificate:
                row = await read_member_projection(tx, team_id=team_id, did_key=did_key)
                assert row is not None  # The UPDATE lock still holds the row.
                snapshot = replace(snapshot, member=row)

    did_aw, address = binding.did_aw, binding.address
    address_resolution = AddressResolution()
    if binding_refusal is not None:
        stored = row.verified_identity()
        if not stored["did_aw"] or stored["did_aw"] != binding_did_aw.strip():
            raise binding_refusal
        did_aw = stored["did_aw"]
        if binding_refusal.address_missing:
            address_resolution = AddressResolution(
                AddressResolutionState.WITHHELD,
                stored_address=stored["address"] or None,
            )
        else:
            address = stored["address"] or ""
    identity = TeamIdentity(
        team_id=team_id,
        alias=cert_info["alias"],
        did_key=did_key,
        did_aw=did_aw,
        address=address,
        agent_id=str(row["agent_id"]),
        identity_scope=normalize_identity_scope(cert_info.get("identity_scope")),
        certificate_id=cert_info.get("certificate_id", ""),
        verified_team_did_key=verified_team_did_key,
        certificate_verified=True,
        address_resolution=address_resolution,
        live_authority=cert_info.get("live_authority"),
    )
    assert snapshot is not None
    if (
        request is not None
        and fallback is not None
        and not getattr(request.state, "identity_evidence_fallback_reported", False)
    ):
        request.state.identity_evidence_fallback_reported = True
        logger.info(
            "Optional identity evidence fallback: team=%s reason=%s",
            team_id,
            fallback.value,
        )
        _IDENTITY_EVIDENCE_FALLBACKS.labels(reason=fallback.value).inc()
    memo = request_memo()
    if request is not None and memo is not None:
        # After reacceptance, row is the persisted projection from the UPDATE
        # transaction. A verifier-only snapshot never publishes admission.
        memo[_ADMITTED_MEMBER] = _AdmittedMember(
            snapshot._request_state,
            row,
            credential,
            cert_info.get("_standing_registry_client"),
            cert_info.get("_certificate_standing"),
        )
    return ResolvedTeamMembership(identity, snapshot)


# ---------------------------------------------------------------------------
# Shared certificate verification (steps 1-5, no agent lookup)
# ---------------------------------------------------------------------------


async def verify_request_certificate(
    request: Request,
    db,
    *,
    fresh: bool = False,
    identity_evidence: IdentityEvidencePolicy = IdentityEvidencePolicy.ENFORCE,
    ordinary_member: bool = False,
    live: bool = False,
) -> dict:
    """Verify a request's DIDKey signature and team certificate.

    A ``live`` request is an act that creates authority
    (docs/team-auth-envelope-v2.md, "Ordinary member standing"): steps 4-5
    and the identity binding read the registry live, never the cached
    windows, and cert_info["live_authority"] records that observation for
    the act's final locked use. A relied-on ID-tree status is acquired live
    too (docs/id-certificates.md R-1).

    An ordinary member request (``ordinary_member``) at the standing cutover
    (config.require_member_standing) is admitted by its standing statement
    and the member's live-connect row instead of steps 4-5: no team-key
    read and no registry certificate standing check. Identity evidence keeps
    its own checks.

    Steps 1-5 of the auth pipeline:
    1. Parse Authorization: DIDKey <did:key> <signature>
    2. Verify Ed25519 signature over canonical JSON payload + timestamp
    3. Parse and verify team certificate (X-AWID-Team-Certificate)
    4. Resolve team public key from awid registry
    5. Check revocation list from awid registry

    Returns cert_info dict (team_id, alias, did_key, identity_scope,
    certificate_id, member_did_aw, member_address, identity_binding). The member claims are
    empty strings for local certificates. Does NOT look up the agent
    in the local DB — suitable for /v1/connect where the agent may not
    exist yet.

    Ordinary embedding routes may PREFER_LIVE identity evidence with a
    bounded, read-only fallback to the admitted member's stored stable
    DID. Resolve membership for that projection. The certificate and its
    standing must pass under every policy. Only ENFORCE can require fresh proof.

    Raises HTTPException on any failure.
    """
    if not isinstance(identity_evidence, IdentityEvidencePolicy):
        raise ValueError("Use a named identity evidence policy")
    if live and ordinary_member:
        raise ValueError("A live act carries no standing statement")
    fresh = fresh or live
    if fresh and identity_evidence is not IdentityEvidencePolicy.ENFORCE:
        raise ValueError("Fresh identity evidence requires ENFORCE")

    # -- Step 1: Extract DIDKey auth header --
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    did_key, signature_b64 = parse_didkey_auth(auth_header)

    # -- Step 2: Verify the request envelope using the cached body hash. --
    timestamp = require_timestamp(request)
    enforce_timestamp_skew(timestamp)

    cert_header = request.headers.get("X-AWID-Team-Certificate")
    if not cert_header:
        raise HTTPException(
            status_code=401, detail="Missing X-AWID-Team-Certificate header"
        )

    try:
        cert_data = decode_team_certificate(cert_header)
    except TeamCertificateError as e:
        raise certificate_refusal(e) from None

    cert_team_id = cert_data.get("team_id")
    try:
        # The team key is read for the normalised id but rows are keyed on
        # this string: only the canonical spelling names the team (aweb-adib).
        certificate_team_scope(cert_team_id)
    except TeamCertificateError as e:
        raise certificate_refusal(e) from None

    # Verify Ed25519 signature over the team-auth request envelope.
    # Legacy clients sign compact v1: {team_id, timestamp, body_sha256}.
    # Current clients sign request-bound v2 in X-AWEB-Signed-Payload.
    body_sha256 = request_body_sha256(request)
    allowed_audiences = (
        _team_auth_allowed_audiences(request)
        if str(request.headers.get("X-AWEB-Signed-Payload") or "").strip()
        else []
    )
    try:
        envelope = team_auth_signature_payload(
            request,
            team_id=cert_team_id,
            timestamp=timestamp,
            body_sha256=body_sha256,
            allowed_audiences=allowed_audiences,
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    try:
        verify_did_key_signature(
            did_key=did_key,
            payload=envelope.canonical_payload,
            signature_b64=signature_b64,
        )
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid DIDKey signature")

    standing_identity = None
    if ordinary_member and require_member_standing():
        cert_info, team_did_key, standing_identity = await _admit_by_standing(
            request,
            db=db,
            cert_team_id=cert_team_id,
            cert_header=cert_header,
            did_key=did_key,
            payload=envelope.payload,
        )
    else:
        # The age of a live observation runs from its first registry request.
        acquired_at = observation_started()
        cert_info, team_did_key = await _verify_admitting_certificate(
            request,
            db=db,
            cert_team_id=cert_team_id,
            cert_header=cert_header,
            cert_data=cert_data,
            did_key=did_key,
            evidence=EvidenceMode.FRESH if live else EvidenceMode.CACHED,
        )

    if standing_identity is not None:
        # The identity evidence verified at this credential's live connect,
        # covered by the issuer's feed: no live binding or chain read
        # (docs/awid-sot.md, the commit rule).
        binding = _reuse_standing_identity(request, did_key, standing_identity)
    elif identity_evidence is IdentityEvidencePolicy.PREFER_LIVE:
        deadline = (
            asyncio.get_running_loop().time() + _OPTIONAL_IDENTITY_EVIDENCE_SECONDS
        )
        binding, refusal, fallback = await _prefer_live_identity_evidence(
            request,
            did_key=did_key,
            did_aw=cert_info["member_did_aw"],
            address=cert_info["member_address"],
            deadline=deadline,
        )
        cert_info["_identity_binding_refusal"] = refusal
        cert_info["_identity_evidence_fallback"] = fallback
        cert_info["_identity_evidence_deadline"] = deadline
    else:
        # An identity whose verified chain selects another registry is read
        # there: a 404 at this server's own registry does not say it is
        # unknown or unenrolled (docs/id-certificates.md:965-1011).
        status = LiveStatus() if live else None
        selected = await selected_id_registry(
            request,
            did_key=did_key,
            did_aw=cert_info.get("member_did_aw", "") or "",
            status=status,
        )
        binding = await verify_identity_binding(
            request,
            did_key=did_key,
            did_aw=cert_info.get("member_did_aw", ""),
            address=cert_info.get("member_address", ""),
            fresh=fresh,
            registry_origin=selected.origin if selected is not None else None,
        )
        if selected is not None and (
            binding.id_tree is None
            or not binding.id_tree.enrolled
            or binding.id_tree.domain != selected.domain
        ):
            # The selected registry's own enrollment must agree with the chain.
            raise IdentityBindingError(IdentityBindingCode.MISMATCH)
        await authenticate_id_chain(request, binding, live=live, status=status)
    cert_info["_identity_evidence"] = identity_evidence
    cert_info["identity_kind"] = getattr(request.state, "identity_kind", None)
    cert_info["identity_binding"] = binding
    cert_info["identity_binding_fresh"] = binding.fresh_observation
    cert_info["verified_member_did_aw"] = binding.did_aw
    cert_info["verified_member_address"] = binding.address
    cert_info["did_aw_verified_key"] = did_key if binding.did_aw else ""
    # Include the registry-resolved team key (not the certificate's claim)
    cert_info["verified_team_did_key"] = team_did_key
    # The standing value the member signed, for an act that consumes it
    # outside ordinary admission (cross-issuer connect records its handle).
    cert_info["signed_standing"] = envelope.payload.get("standing")
    if live:
        cert_info["live_authority"] = LiveAuthority(
            team_id=cert_info["team_id"],
            did_key=did_key,
            certificate_id=cert_info["certificate_id"],
            team_did_key=team_did_key,
            did_aw=binding.did_aw,
            address=binding.address,
            acquired_at=acquired_at,
        )
    if envelope.version == 1:
        count_legacy_request_auth(request, "certificate")
    set_verified_audit_actor(
        request,
        AuditActor(
            team_id=cert_info["team_id"],
            principal_type="c",
            auth_mode="team_auth_v2" if envelope.version == 2 else "team_auth_v1",
            did_key=cert_info["did_key"],
            did_aw=binding.did_aw or None,
        ),
    )
    return cert_info


async def _admit_by_standing(
    request: Request,
    *,
    db,
    cert_team_id: str,
    cert_header: str,
    did_key: str,
    payload: dict,
) -> tuple[dict, str]:
    """Admit the member by its statement, the live-connect row and the feed."""
    row = await _aweb_db(db).fetch_one(
        """
        SELECT accepted_team_did_key, standing_certificate_sha256, standing_issuer,
               standing_did_aw, standing_address, standing_identity_issuer,
               standing_id_chain, standing_id_chain_result,
               standing_id_certificate_sha256, standing_id_did_key, standing_id_handle
        FROM {{tables.agents}}
        WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL
        """,
        cert_team_id,
        did_key,
    )
    feeds = getattr(request.app.state, "standing_feeds", None)
    if feeds is None:
        raise standing_unavailable("this server is not following a standing feed")
    admitted = await admit_member_standing(
        feeds,
        payload=payload,
        cert_header=cert_header,
        did_key=did_key,
        row=None if row is None else dict(row),
    )
    request.state.member_standing = (feeds, admitted)
    cert_info = project_verified_team_certificate(admitted.certificate.claims)
    cert_info["certificate_fingerprint"] = admitted.certificate.fingerprint
    return (
        cert_info,
        row["accepted_team_did_key"],
        _reusable_identity(row, cert_info, admitted),
    )


def _reusable_identity(row, cert_info: dict, admitted) -> dict | None:
    """The row's live-connect identity evidence, where an admitted statement covers it.

    Reused only when the certificate claims that identity, and the identity
    is local, or its registry is the team's standing issuer, or this request's
    ID statement from that registry was admitted. Otherwise the identity
    keeps its live checks.
    """
    result = stored_id_chain(row["standing_id_chain_result"])
    if result is None:
        return None
    did_aw = row["standing_did_aw"] or ""
    if (cert_info.get("member_did_aw") or "") != did_aw:
        return None
    # Any global fact, or a chain a local seat carries, must be committed by a
    # registry whose admitted statement this request carries (docs/awid-sot.md,
    # the commit rule).
    has_facts = bool(did_aw or row["standing_address"] or row["standing_id_chain"])
    covering = {admitted.team.statement.issuer}
    if admitted.identity is not None:
        covering.add(admitted.identity.statement.issuer)
    if has_facts and row["standing_identity_issuer"] not in covering:
        return None
    # A local seat's chain is committed only by its nearest registered
    # identity's ID statement. Its team statement attests its team certificate,
    # which a revocation of that identity, such as its machine's, does not end:
    # the certificate names no did:aw to bind it by. Without an admitted ID
    # statement, the chain keeps its live check (aweb-aehq).
    if not did_aw and row["standing_id_chain"] and admitted.identity is None:
        return None
    return {
        "did_aw": did_aw,
        "address": row["standing_address"] or "",
        "id_chain": stored_id_chain(row["standing_id_chain"]),
        "id_chain_result": result,
    }


def _reuse_standing_identity(request: Request, did_key: str, evidence: dict):
    request.state.id_chain = evidence["id_chain"]
    request.state.id_chain_result = evidence["id_chain_result"]
    request.state.identity_kind = IdentityKindObservation(
        did_key, evidence["did_aw"], MappingProxyType(dict(evidence["id_chain_result"]))
    )
    return IdentityBinding(
        did_aw=evidence["did_aw"],
        address=evidence["address"],
        fresh_observation=False,
        did_key=did_key,
    )


async def recheck_request_standing(request: Request | None, db, *, agent_id) -> None:
    """Re-decide standing for this request after a lock wait.

    The member's row must still bind the exact admitted credential, and the
    statement must still admit against the applied feed.
    """
    admitted = getattr(getattr(request, "state", None), "member_standing", None)
    if admitted is None:
        return
    feeds, receipt = admitted
    await require_bound_row(
        db,
        agent_id=UUID(str(agent_id)) if agent_id is not None else None,
        admitted=receipt,
    )
    recheck_member_standing(feeds, receipt)


async def _verify_admitting_certificate(
    request: Request,
    *,
    db,
    cert_team_id: str,
    cert_header: str,
    cert_data: dict,
    did_key: str,
    evidence: EvidenceMode = EvidenceMode.CACHED,
) -> tuple[dict, str]:
    """Verify the certificate against the admitted key and registry records.

    ``evidence`` selects the team key and revocation reads: CACHED for
    ordinary admission, FRESH for an act that creates authority.
    """
    # -- Step 4: Resolve team public key from awid --
    team_did_key = await _resolve_team_key(
        request, cert_team_id, db=_aweb_db(db), evidence=evidence
    )
    if not team_did_key:
        raise HTTPException(status_code=401, detail="unknown_team")

    # Only a valid certificate may spend the registration-miss budget. A
    # certificate signature failure alone may spend the team-key refresh; a
    # key already read live has nothing fresher to refresh to.
    try:
        try:
            checked = verify_team_certificate_claims(
                cert_header,
                subject_did_key=did_key,
                team_did_key=team_did_key,
            )
        except TeamCertificateError as exc:
            if exc.reason != "bad_signature" or evidence is EvidenceMode.FRESH:
                raise
            refreshed_key = await _resolve_team_key(
                request,
                cert_team_id,
                db=_aweb_db(db),
                rejected_key=team_did_key,
            )
            if not refreshed_key:
                raise
            team_did_key = refreshed_key
            checked = verify_team_certificate_claims(
                cert_header,
                subject_did_key=did_key,
                team_did_key=team_did_key,
            )
            evidence = EvidenceMode.FRESH

        certificate_id = checked.claims["certificate_id"]
        registry_client = application_registry_client(request.app.state)
        if evidence is EvidenceMode.FRESH and require_member_standing():
            status = await fresh_certificate_status(
                registry_client, cert_team_id, certificate_id
            )
            if status is None:
                raise TeamCertificateError("unregistered")
            if status["status"] == "revoked":
                raise TeamCertificateError("revoked")
            if status["team_did_key"] != team_did_key:
                raise _superseded_team_key()
            standing = CertificateStanding(
                CertificateStandingState.ACTIVE,
                registration=RegistrationDecision(
                    mode=configured_registration_mode(),
                    state=RegistrationState.REGISTERED,
                ),
            )
        else:
            standings = await read_certificate_standings(
                registry_client,
                cert_team_id,
                [certificate_id],
                request=request,
                revocation_evidence=evidence,
            )
            standing = standings[certificate_id]
            standing.require_active()
            if standing.refreshed_after_miss:
                pin = await AdmittedTeamKeys(_aweb_db(db)).pin(cert_team_id)
                if pin is not None and pin.team_did_key != team_did_key:
                    raise _superseded_team_key()
    except TeamCertificateError as exc:
        if (
            exc.reason == "bad_signature"
            and str(cert_data.get("team_did_key") or "").strip() != team_did_key
        ):
            raise _superseded_team_key() from None
        if exc.reason == "unregistered":
            logger.warning(
                "certificate existence check failed: a certificate presented for team %s "
                "is not registered at the AWID registry",
                cert_team_id,
            )
        raise certificate_refusal(exc) from None
    cert_info = project_verified_team_certificate(checked.claims)
    cert_info["certificate_fingerprint"] = checked.fingerprint
    cert_info["registration_decision"] = standing.registration
    cert_info["_standing_registry_client"] = registry_client
    cert_info["_certificate_standing"] = standing
    return cert_info, team_did_key


async def resolve_team_identity_with_grant_scope(
    request: Request,
    db,
    *,
    grant_scope: str | None,
    membership_refusal_detail: str | None = None,
    ordinary_member: bool = True,
    live: bool = False,
) -> TeamIdentity:
    """Resolve native certificate/grant authority under a declared grant scope.

    ``ordinary_member=False`` keeps a request off the standing statement.
    ``live`` is an authority-creating act: it carries no standing statement
    even at the standing cutover, and reads its evidence live
    (docs/team-auth-envelope-v2.md, "Ordinary member standing").

    docs/identity.md:770-781: delegation cannot widen the operation's scope.
    Embedding hosts apply their own account fences to this same native result.
    """
    if (request.headers.get("Authorization") or "").lstrip().startswith("AWEB-Grant "):
        from aweb.identity_grant_auth import verify_identity_grant_team_identity

        if grant_scope is None:
            if is_operator_audit_request(request):
                # Verify solely to attribute the refusal, never to grant the
                # operation. The subject, not the session key, is the actor.
                identity = await verify_identity_grant_team_identity(
                    request, db, required_scope=GRANT_SCOPE_ANY
                )
                assert identity.grant is not None
                set_verified_audit_actor(
                    request,
                    AuditActor(
                        team_id=identity.team_id,
                        principal_type="c",
                        auth_mode="identity_grant",
                        did_key=identity.did_key,
                        did_aw=identity.did_aw or None,
                        grant_id=identity.grant.grant_id,
                    ),
                )
            raise HTTPException(status_code=403, detail="outside grant scope")

        return await verify_identity_grant_team_identity(
            request, db, required_scope=grant_scope
        )

    cert_info = await verify_request_certificate(
        request, db, ordinary_member=ordinary_member and not live, live=live
    )

    aweb_db = _aweb_db(db)
    try:
        return await resolve_team_identity(aweb_db, cert_info, request=request)
    except CurrentMembershipRequired as e:
        logger.warning("Native membership refusal: %s", e)
        if membership_refusal_detail is not None:
            raise CurrentMembershipRefusal(membership_refusal_detail) from e
        raise HTTPException(status_code=403, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))


# Existing embedding callers and the public API share one implementation.
_get_team_identity_with_grant_scope = resolve_team_identity_with_grant_scope


# The request state key that marks an identity admitted only to retry its own
# workspace's committed delete.
OWN_DELETED_WORKSPACE_RETRY = "own_deleted_workspace_retry"


async def _own_deleted_workspace_identity(
    request: Request, db, workspace_id: str
) -> TeamIdentity | None:
    """The identity a member's own committed delete is retried with.

    A member's DELETE of its own workspace commits, deleting the workspace and
    the member row, and its response can be lost. The route's deleted-workspace
    branch returns that committed result again, but ordinary admission (the
    member check, or at the standing cutover the live-connect row) refuses the
    deleted member. This admits exactly that retry: a DELETE whose certificate
    is verified live here (signature, team key, registry revocation; the
    verifier every authority-creating request uses), naming a soft-deleted
    workspace of the certificate's team that was bound to a deleted member with
    this certificate's did:key and certificate ID. Nothing else is admitted,
    and the identity is marked so the route serves it only from its deleted
    branch.
    """
    if request.method != "DELETE":
        return None
    try:
        workspace = UUID(workspace_id)
    except ValueError:
        return None
    cert_info = await verify_request_certificate(request, db, ordinary_member=False)
    team_id, did_key, certificate_id, verified_team_did_key = _snapshot_credential(
        cert_info
    )
    if not certificate_id:
        return None
    row = await _aweb_db(db).fetch_one(
        """
        SELECT a.agent_id, a.alias, a.did_aw, a.address, a.identity_scope
        FROM {{tables.workspaces}} w
        JOIN {{tables.agents}} a
          ON a.agent_id = w.agent_id
         AND a.team_id = w.team_id
        WHERE w.workspace_id = $1
          AND w.team_id = $2
          AND w.deleted_at IS NOT NULL
          AND a.deleted_at IS NOT NULL
          AND a.did_key = $3
          AND a.certificate_id = $4
        """,
        workspace,
        team_id,
        did_key,
        certificate_id,
    )
    if row is None:
        return None
    request.scope.setdefault("state", {})[OWN_DELETED_WORKSPACE_RETRY] = str(workspace)
    return TeamIdentity(
        team_id=team_id,
        alias=row["alias"],
        did_key=did_key,
        did_aw=row["did_aw"] or "",
        address=row["address"] or "",
        agent_id=str(row["agent_id"]),
        identity_scope=normalize_identity_scope(row["identity_scope"]),
        certificate_id=certificate_id,
        verified_team_did_key=verified_team_did_key or None,
        certificate_verified=True,
    )


async def get_workspace_delete_identity(
    request: Request, workspace_id: str, db=Depends(get_db)
) -> TeamIdentity:
    """FastAPI dependency for DELETE /v1/workspaces/{workspace_id} only.

    Admission is get_team_identity's, unchanged, standing path included. Only
    when it refuses with 403 is a member's own committed delete considered for
    retry (_own_deleted_workspace_identity); if that does not hold, the
    original refusal stands. Grants are never considered.
    """
    try:
        return await get_team_identity(request, db)
    except HTTPException as refused:
        if refused.status_code != 403 or (
            request.headers.get("Authorization") or ""
        ).lstrip().startswith("AWEB-Grant "):
            raise
        retry = await _own_deleted_workspace_identity(request, db, workspace_id)
        if retry is None:
            raise
        return retry


async def get_team_identity(request: Request, db=Depends(get_db)) -> TeamIdentity:
    """FastAPI dependency: authenticate request via team certificate.

    Full auth pipeline (steps 1-6): verifies the certificate and resolves the
    agent from the local DB. Grant principals are denied here unless a route
    opts in through team_identity_with_grant_scope(...); undeclared routes fail
    closed for grants.
    """
    return await resolve_team_identity_with_grant_scope(request, db, grant_scope=None)


async def get_live_team_identity(request: Request, db=Depends(get_db)) -> TeamIdentity:
    """FastAPI dependency for an act that creates authority.

    Grant mint, app installation and approval, task answers and hook owner
    acts use their existing request contract and a live check with the
    owners of the facts they rely on; they carry no standing statement. The
    identity's live_authority is that evidence, for the act's final locked
    use.
    """
    return await resolve_team_identity_with_grant_scope(
        request, db, grant_scope=None, live=True
    )


async def renew_live_authority(
    request: Request, db, identity: TeamIdentity
) -> TeamIdentity:
    """Read an act's live evidence again after its network work.

    The same verifier reads it, so the fetch that preceded it spends none of
    the evidence's age. The renewed observation must be of the same subject:
    team, member key, certificate, team key and identity.
    """
    held = identity.live_authority
    if held is None:
        raise ValueError("Only a live act renews its evidence")
    renewed = (await verify_request_certificate(request, db, live=True))[
        "live_authority"
    ]
    if replace(renewed, acquired_at=held.acquired_at) != held:
        raise HTTPException(status_code=409, detail="live_authority_changed")
    return replace(identity, live_authority=renewed)


def team_identity_with_grant_scope(
    scope: str, *, membership_refusal_detail: str | None = None
):
    """Return a dependency that accepts either root team auth or a scoped grant."""
    if scope != GRANT_SCOPE_ANY and scope not in GRANT_SCOPES:
        raise AssertionError(f"unknown grant scope declaration: {scope}")

    async def dependency(request: Request, db=Depends(get_db)) -> TeamIdentity:
        return await resolve_team_identity_with_grant_scope(
            request,
            db,
            grant_scope=scope,
            membership_refusal_detail=membership_refusal_detail,
        )

    dependency._aweb_grant_scope = scope  # type: ignore[attr-defined]
    return dependency


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------
