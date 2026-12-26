"""Team management endpoints for the awid registry."""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Any, Literal
from uuid import UUID

import asyncpg
from awid.contract import normalize_identity_scope
from awid.controller_request import (
    PATH_SIGNED_READ_EVENT,
    ControllerAuthRoute,
    record_accepted_auth,
    verified_controller_proof,
    verify_controller_json_request,
)
from awid.did import public_key_from_did
from awid.dns_auth import (
    enforce_timestamp_skew,
    parse_didkey_auth,
    require_timestamp,
)
from awid.dns_auth import validate_did_key as _validate_did_key
from awid.key_times import KeyTime, WordKind, key_times
from awid.pagination import (
    decode_cursor,
    encode_cursor,
    validate_pagination_params,
)
from awid.ratelimit import (
    SignerCharge,
    count_signer,
    write_with_signer_charge,
    AWID_SERVICE_TOKEN_HEADER,
    rate_limit_dep,
    trusted_service_token_matches,
)
from awid.signing import (
    VerifyResult,
    canonical_json_bytes,
    verify_signature_with_public_key,
)
from awid.team_certificate import TeamCertificateError, verify_team_certificate_claims
from awid.team_ids import build_team_id
from awid.team_server_record import TeamServerRecordError, verify_team_server_record
from awid.utc_timestamps import parse_utc_microseconds, parse_utc_seconds
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from pgdbm.errors import QueryError
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from awid_service.resigned_records import ResignedRecords, apply_resigned_records
from awid_service.delivery_origin import validate_delivery_origin
from awid_service.controller_authority import authorize_namespace_write
from awid_service.deps import get_db
from awid_service.id_tree_clock import Clock, app_clock
from awid_service.standing_feed import (
    MemberStandingStatement,
    StandingFeedUnavailableError,
    StandingSigner,
    append_invalidations,
    new_handle,
    sign_member_standing,
)
from awid_service.team_key_words import (
    KeyWords,
    MemberKeys,
    has_words,
    member_keys,
    read_words,
    word_of,
)

_TEAM_NAME_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")

router = APIRouter(
    prefix="/v1/namespaces/{domain}/teams",
    tags=["teams"],
    route_class=ControllerAuthRoute,
)


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------


async def _verify_signed_request(
    request: Request,
    *,
    domain: str,
    operation: str,
    extra_payload: dict[str, str] | None = None,
) -> str:
    """Verify DIDKey signature over a domain-scoped payload. Returns caller did:key."""
    payload = {"domain": domain, "operation": operation}
    if extra_payload:
        payload.update(extra_payload)
    return await verify_controller_json_request(request, payload_dict=payload)


async def _require_team_controller(
    request: Request,
    db,
    *,
    domain: str,
    name: str,
    operation: str,
    capture_namespace: bool = False,
    **extra,
) -> tuple[str, dict]:
    """Verify auth against the team's own public key. Returns (caller_did, team_row)."""
    caller_did = await _verify_signed_request(
        request,
        domain=domain,
        operation=operation,
        extra_payload={"team_name": name, **extra} if extra else {"team_name": name},
    )
    row = await db.fetch_one(
        """
        SELECT team_uuid, team_did_key, key_tenure,
               (SELECT namespace_id FROM {{tables.dns_namespaces}}
                WHERE $3::boolean AND domain = $1 AND deleted_at IS NULL) AS namespace_id
        FROM {{tables.teams}}
        WHERE domain = $1 AND name = $2 AND deleted_at IS NULL
        """,
        domain,
        name,
        capture_namespace,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Team not found")
    if caller_did != row["team_did_key"]:
        raise HTTPException(
            status_code=403, detail="Only the team controller can perform this action"
        )
    await count_signer(request, f"team:{row['team_uuid']}")
    return caller_did, row


async def _lock_team_authority(tx, team: dict) -> None:
    """Keep the observed namespace and team key current through the write."""
    # Retirement takes its exclusive namespace lock before checking for live
    # certificates. Take the shared lock before any team lock to order the
    # insert and the guard without reversing the cascade's lock order.
    namespace = await tx.fetch_value(
        """
        SELECT namespace_id FROM {{tables.dns_namespaces}}
        WHERE namespace_id = $1 AND deleted_at IS NULL
        FOR SHARE
        """,
        team["namespace_id"],
    )
    if namespace is None:
        raise HTTPException(status_code=404, detail="Team not found")

    row = await tx.fetch_one(
        """
        SELECT team_did_key, key_tenure FROM {{tables.teams}}
        WHERE team_uuid = $1 AND deleted_at IS NULL
        FOR UPDATE
        """,
        team["team_uuid"],
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Team not found")
    if (
        row["team_did_key"] != team["team_did_key"]
        or row["key_tenure"] != team["key_tenure"]
    ):
        raise HTTPException(
            status_code=409,
            detail={
                "code": "team_key_not_current",
                "message": "The team key changed while this request was checked",
            },
        )


def _validate_team_name_path(name: str) -> str:
    if not _TEAM_NAME_PATTERN.fullmatch(name):
        raise HTTPException(
            status_code=422,
            detail="team name must be lowercase alphanumeric with hyphens (e.g. 'backend', 'my-team')",
        )
    return name


def _parse_member_address(member_address: str) -> tuple[str, str]:
    parts = member_address.strip().split("/", 1)
    if len(parts) != 2:
        raise HTTPException(
            status_code=422, detail="member_address must be domain/name"
        )
    domain = parts[0].strip().lower().rstrip(".")
    name = parts[1].strip().lower()
    if not domain or not name:
        raise HTTPException(
            status_code=422, detail="member_address must be domain/name"
        )
    return domain, name


async def _require_member_address_owned_by_did_aw(
    db,
    *,
    member_address: str | None,
    member_did_aw: str | None,
) -> None:
    member_address = (member_address or "").strip()
    if not member_address:
        return
    member_did_aw = (member_did_aw or "").strip()
    if not member_did_aw:
        raise HTTPException(
            status_code=422,
            detail="member_did_aw is required when member_address is set",
        )

    address_domain, address_name = _parse_member_address(member_address)
    row = await db.fetch_one(
        """
        SELECT pa.did_aw
        FROM {{tables.public_addresses}} pa
        JOIN {{tables.dns_namespaces}} ns ON ns.namespace_id = pa.namespace_id
        WHERE ns.domain = $1
          AND pa.name = $2
          AND pa.deleted_at IS NULL
          AND ns.deleted_at IS NULL
        LIMIT 1
        """,
        address_domain,
        address_name,
    )
    if row is None:
        raise HTTPException(status_code=422, detail="member_address is not registered")
    resolved_did_aw = str(row["did_aw"] or "").strip()
    if resolved_did_aw != member_did_aw:
        raise HTTPException(
            status_code=422,
            detail=f"member_address belongs to {resolved_did_aw}, not {member_did_aw}",
        )


def _parse_certificate_blob(value: str | None) -> dict | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
        cert = json.loads(raw)
    except Exception as exc:
        raise HTTPException(
            status_code=422, detail="certificate must be base64-encoded JSON"
        ) from exc
    if not isinstance(cert, dict):
        raise HTTPException(
            status_code=422, detail="certificate must decode to a JSON object"
        )
    return cert


def _certificate_scope_from_payload(cert: dict) -> str:
    """Return canonical identity_scope from current or legacy certificate JSON."""
    if cert.get("identity_scope") is None and cert.get("lifetime") is None:
        raise HTTPException(
            status_code=422, detail="certificate identity_scope is required"
        )
    try:
        return normalize_identity_scope(
            cert.get("identity_scope") or cert.get("lifetime")
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _verify_certificate_blob(
    certificate: str | None,
    *,
    team_id: str,
    team_did_key: str,
    body: "CertificateRegisterRequest",
) -> None:
    cert = _parse_certificate_blob(certificate)
    if cert is None:
        raise HTTPException(
            status_code=422, detail="team-signed certificate blob is required"
        )

    expected = {
        "version": 1,
        "certificate_id": body.certificate_id,
        "team_id": team_id,
        "team_did_key": team_did_key,
        "member_did_key": body.member_did_key,
        "alias": body.alias,
    }
    if body.member_did_aw:
        expected["member_did_aw"] = body.member_did_aw
    if body.member_address:
        expected["member_address"] = body.member_address

    for key, expected_value in expected.items():
        if cert.get(key) != expected_value:
            raise HTTPException(
                status_code=422, detail=f"certificate {key} does not match registration"
            )

    if _certificate_scope_from_payload(cert) != body.identity_scope:
        raise HTTPException(
            status_code=422,
            detail="certificate identity_scope does not match registration",
        )

    for key in ("member_did_aw", "member_address"):
        if not expected.get(key) and cert.get(key):
            raise HTTPException(
                status_code=422, detail=f"certificate {key} does not match registration"
            )

    signature = cert.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise HTTPException(status_code=422, detail="certificate signature is required")
    issued_at = cert.get("issued_at")
    if not isinstance(issued_at, str) or not issued_at.strip():
        raise HTTPException(status_code=422, detail="certificate issued_at is required")

    payload = {k: v for k, v in cert.items() if k != "signature"}
    try:
        public_key = public_key_from_did(team_did_key)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="team_did_key is invalid") from exc
    if (
        verify_signature_with_public_key(
            public_key, canonical_json_bytes(payload), signature
        )
        != VerifyResult.VERIFIED
    ):
        raise HTTPException(
            status_code=422, detail="certificate signature verification failed"
        )


def _verify_path_signature(request: Request, authorization: str | None) -> str:
    try:
        did_key, sig = parse_didkey_auth(authorization)
        timestamp = require_timestamp(request)
        enforce_timestamp_skew(timestamp)
        payload = f"{timestamp}\n{request.method}\n{request.url.path}".encode("utf-8")
        if (
            verify_signature_with_public_key(public_key_from_did(did_key), payload, sig)
            != VerifyResult.VERIFIED
        ):
            raise ValueError("invalid signature")
        return did_key
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


READ_TEAM_OPERATION = "read_team"
_SIGNED_PAYLOAD_HEADER = "X-AWEB-Signed-Payload"


async def _signed_reader(
    request: Request, *, domain: str, name: str | None
) -> str | None:
    """The did:key that signed this team read, or None when it is unsigned.

    A covering envelope (operation read_team, claims domain and, for one team,
    name) binds this registry, the method and the path with its query. The path
    signature binds the path only; it is accepted and counted until measured
    unused. A supplied proof that does not verify is refused, never read as
    anonymous. The route decides what the verified key may read.
    """
    if request.headers.get(_SIGNED_PAYLOAD_HEADER) is not None:
        claims = {"domain": domain, "operation": READ_TEAM_OPERATION}
        if name is not None:
            claims["name"] = name
        return await verify_controller_json_request(request, payload_dict=claims)
    authorization = request.headers.get("Authorization")
    if not authorization:
        return None
    did_key = _verify_path_signature(request, authorization)
    record_accepted_auth(request, PATH_SIGNED_READ_EVENT, READ_TEAM_OPERATION)
    return did_key


# Machine-readable code for reads blocked by team visibility. The CLI branches
# on it to retry with a signed request; keep it stable.
TEAM_PRIVATE_ERROR_CODE = "team_private"


def _team_private_error() -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={
            "code": TEAM_PRIVATE_ERROR_CODE,
            "message": (
                "Team is private; reads require a same-team signed request "
                "or the trusted service token"
            ),
        },
    )


def _presents_trusted_service_token(request: Request) -> bool:
    """True when the caller presents the configured AWID service token.

    Same header, state attribute, and constant-time comparison as the rate
    limiter's allow_trusted_service exemption (awid.ratelimit.rate_limit_dep);
    an unconfigured deployment accepts no token.
    """
    expected = getattr(request.app.state, "awid_service_token", None)
    presented = (request.headers.get(AWID_SERVICE_TOKEN_HEADER) or "").strip()
    return trusted_service_token_matches(expected, presented)


async def _require_team_read_access(
    request: Request,
    db,
    *,
    team_uuid,
    domain: str,
    name: str,
    team_did_key: str,
    visibility: str,
) -> None:
    """Enforce team visibility on a read route.

    Public teams are readable by anyone. For a private team the caller must
    present either the trusted service token (the aweb server's
    server-to-server revocation fetch) or a signed read (_signed_reader, the
    same verification the certificate blob fetch uses) from the team key or an
    unrevoked member key. Anything else is 403 team_private: existence is
    deliberately disclosed (the team-availability read contract depends on
    404 meaning "name free", and the CLI needs the signal to retry signed).
    """
    if visibility == "public":
        return
    if _presents_trusted_service_token(request):
        return
    caller_did = await _signed_reader(request, domain=domain, name=name)
    if caller_did is not None:
        if caller_did == team_did_key:
            return
        member = await db.fetch_one(
            """
            SELECT 1
            FROM {{tables.team_certificates}}
            WHERE team_uuid = $1 AND member_did_key = $2 AND revoked_at IS NULL
            LIMIT 1
            """,
            team_uuid,
            caller_did,
        )
        if member is not None:
            return
    raise _team_private_error()


# ---------------------------------------------------------------------------
# Request/response models
# ---------------------------------------------------------------------------


class TeamCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=128)
    display_name: str = Field(default="", max_length=256)
    team_did_key: str = Field(..., min_length=1, max_length=256)
    visibility: str = Field(default="private", max_length=32)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not _TEAM_NAME_PATTERN.fullmatch(value):
            raise ValueError(
                "must be lowercase alphanumeric with hyphens (e.g. 'backend', 'my-team')"
            )
        return value

    @field_validator("team_did_key")
    @classmethod
    def validate_team_did_key(cls, value: str) -> str:
        return _validate_did_key(value)

    @field_validator("visibility")
    @classmethod
    def validate_visibility(cls, value: str) -> str:
        if value not in ("public", "private"):
            raise ValueError("must be 'public' or 'private'")
        return value


class MemberCertificateChange(BaseModel):
    """A kept member's certificate under the new key, replacing
    ``old_certificate_id``."""

    model_config = ConfigDict(extra="forbid")

    old_certificate_id: str = Field(..., min_length=1, max_length=256)
    certificate: str = Field(..., min_length=1, max_length=16384)


class TeamRotateKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_team_did_key: str = Field(..., min_length=1, max_length=256)
    new_team_did_key: str = Field(..., min_length=1, max_length=256)
    resigned_records: ResignedRecords | None = None
    member_certificates: list[MemberCertificateChange] = Field(default_factory=list)

    @field_validator("expected_team_did_key", "new_team_did_key")
    @classmethod
    def validate_team_did_key(cls, value: str) -> str:
        return _validate_did_key(value)


class TeamResponse(BaseModel):
    team_id: str
    domain: str
    name: str
    display_name: str
    team_did_key: str
    visibility: str
    created_at: str


class TeamListResponse(BaseModel):
    teams: list[TeamResponse]
    has_more: bool
    next_cursor: str | None = None


class TeamDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=512)


class TeamVisibilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    visibility: str = Field(..., max_length=32)

    @field_validator("visibility")
    @classmethod
    def validate_visibility(cls, value: str) -> str:
        if value not in ("public", "private"):
            raise ValueError("must be 'public' or 'private'")
        return value


def _wire_time(value: str) -> datetime:
    """A time in the ID tree's form or in whole seconds."""
    try:
        return parse_utc_microseconds(value)
    except ValueError:
        return parse_utc_seconds(value)


class TrustAgain(BaseModel):
    """The team trusts the key again: wholly, or up to ``since``."""

    model_config = ConfigDict(extra="forbid")

    did_key: str = Field(..., min_length=1, max_length=256)
    since: str | None

    @field_validator("did_key")
    @classmethod
    def validate_key(cls, value: str) -> str:
        return _validate_did_key(value)

    @field_validator("since")
    @classmethod
    def validate_since(cls, value: str | None) -> str | None:
        if value is not None:
            _wire_time(value)
        return value


class CertificateRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    certificate_id: str = Field(..., min_length=1, max_length=256)
    member_did_key: str = Field(..., min_length=1, max_length=256)
    member_did_aw: str | None = Field(default=None, max_length=256)
    member_address: str | None = Field(default=None, max_length=256)
    alias: str = Field(..., min_length=1, max_length=128)
    identity_scope: str = Field(default="global", max_length=32)
    certificate: str | None = Field(default=None, max_length=16384)
    # The member's standing certificate that this one takes the place of.
    replaces: str | None = Field(default=None, min_length=1, max_length=256)
    # Since when the key of the replaced certificate is not trusted.
    effective_from: str | None = None
    trust_again: list[TrustAgain] = Field(default_factory=list, max_length=100)

    @field_validator("effective_from")
    @classmethod
    def validate_effective_from(cls, value: str | None) -> str | None:
        if value is not None:
            _wire_time(value)
        return value

    @model_validator(mode="after")
    def effective_from_is_of_the_replaced(self):
        if self.effective_from is not None and self.replaces is None:
            raise ValueError("effective_from needs the certificate that replaces names")
        return self

    @model_validator(mode="before")
    @classmethod
    def normalize_lifetime_scope(cls, data):
        if not isinstance(data, dict):
            return data
        values = dict(data)
        lifetime = values.pop("lifetime", None)
        if lifetime is not None:
            lifetime_scope = normalize_identity_scope(str(lifetime))
            if (
                values.get("identity_scope") is not None
                and normalize_identity_scope(str(values["identity_scope"]))
                != lifetime_scope
            ):
                raise ValueError("lifetime does not match identity_scope")
            values.setdefault("identity_scope", lifetime_scope)
        return values

    @field_validator("member_did_key")
    @classmethod
    def validate_member_did_key(cls, value: str) -> str:
        return _validate_did_key(value)

    @field_validator("identity_scope")
    @classmethod
    def validate_identity_scope(cls, value: str) -> str:
        return normalize_identity_scope(value)


class CertificateRegisterResponse(BaseModel):
    registered: bool
    certificate_id: str


class CertificateStatusResponse(BaseModel):
    team_id: str
    team_did_key: str
    status: Literal["active", "revoked"]
    revoked_at: str | None
    # The member's next certificate after a revoked one, or null.
    replaced_by: str | None
    # The time that counts now for the key that the certificate names, or null,
    # and when the registry took the word that decides.
    not_trusted_since: str | None
    said_at: str | None


class CertificateResponse(BaseModel):
    team_id: str
    certificate_id: str
    member_did_key: str
    member_did_aw: str | None = None
    member_address: str | None = None
    alias: str
    identity_scope: str
    issued_at: str
    revoked_at: str | None = None


class CertificateFetchResponse(CertificateResponse):
    certificate: str
    standing: MemberStandingStatement | None = Field(
        default=None, exclude_if=lambda statement: statement is None
    )


class CertificateListResponse(BaseModel):
    certificates: list[CertificateResponse]
    has_more: bool
    next_cursor: str | None = None


class TeamMemberReferenceResponse(BaseModel):
    team_id: str
    certificate_id: str
    member_did_key: str
    member_did_aw: str | None = None
    member_address: str | None = None
    alias: str
    identity_scope: str
    issued_at: str


class CertificateRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    certificate_id: str = Field(..., min_length=1, max_length=256)
    # Since when the key that the certificate names is not trusted; with the
    # revocation, or later on a certificate that is already revoked.
    effective_from: str | None = None
    # Only on a certificate that is already revoked: it takes nobody in.
    trust_again: list[TrustAgain] = Field(default_factory=list, max_length=100)

    @field_validator("effective_from")
    @classmethod
    def validate_effective_from(cls, value: str | None) -> str | None:
        if value is not None:
            _wire_time(value)
        return value


class KeyTrust(BaseModel):
    """The time that counts now for one key of a member, or null, and when the
    registry took the word that decides."""

    did_key: str
    not_trusted_since: str | None
    said_at: str | None


class CertificateRevokeResponse(BaseModel):
    revoked: bool
    certificate_id: str
    revoked_at: str
    # The member's keys, once the team has said a word about one of them.
    keys: list[KeyTrust]


# Released clients without pagination read one page as the complete set.
# Keep a page without a limit at least this large; clients with cursor support
# must follow has_more until the entire set is read.
_REVOCATION_PAGE_ROWS = 1000


class RevocationEntry(BaseModel):
    certificate_id: str
    revoked_at: str
    # The member's next certificate, or null.
    replaced_by: str | None


class KeyWordEntry(BaseModel):
    """One word of the team about a key (docs/awid-sot.md, "Not trusted since")."""

    id: str
    kind: WordKind
    did_key: str | None
    since: str | None
    # The word of the change of the team's key that a later time belongs to.
    change: str | None
    # The certificate that it was said with, or that named the key.
    certificate_id: str | None
    said_at: str


class RevocationListResponse(BaseModel):
    revocations: list[RevocationEntry]
    # The team's words in their order, after the last revocation: a page can
    # have both, or words alone.
    key_words: list[KeyWordEntry]
    # Revocation consumers must follow the cursor until has_more is false.
    # Missing pagination fields cannot establish completeness for a server
    # that truncates its response at a row limit.
    has_more: bool = False
    next_cursor: str | None = None
    # Where the list stood before this page was read: a reader sends it as
    # ``after`` next time. Null for a list that never had a revocation.
    position: str | None = None
    # The ``after`` this answer goes on from. Null: it is of the whole list.
    after: str | None = None


class TeamRotateResponse(BaseModel):
    team_id: str
    domain: str
    name: str
    display_name: str
    team_did_key: str
    visibility: str
    created_at: str
    key_changed: bool


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


async def _record_team_key_act(
    tx, request: Request, team_uuid: UUID, team_did_key: str
) -> None:
    proof = verified_controller_proof(request)
    await tx.execute(
        """
        INSERT INTO {{tables.team_key_acts}}
            (team_uuid, team_did_key, signer_did_key, signed_payload, signature)
        VALUES ($1, $2, $3, $4, $5)
        """,
        team_uuid,
        team_did_key,
        proof.signer_did_key,
        base64.urlsafe_b64encode(proof.signed_payload).rstrip(b"=").decode("ascii"),
        proof.signature,
    )


@router.post(
    "",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_dep("team_create", allow_trusted_service=True))],
)
async def create_team(
    request: Request,
    domain: str,
    body: TeamCreateRequest,
    db_infra=Depends(get_db),
) -> TeamResponse:
    db = db_infra.get_manager("aweb")
    caller_did = await _verify_signed_request(
        request,
        domain=domain,
        operation="create_team",
        extra_payload={
            "name": body.name,
            "team_did_key": body.team_did_key,
        },
    )

    now = datetime.now(timezone.utc)

    async def write(charge: SignerCharge) -> TeamResponse:
        async with db.transaction() as tx:
            await authorize_namespace_write(
                tx,
                charge,
                domain=domain,
                caller_did=caller_did,
                managing="teams",
            )
            row = await tx.fetch_one(
                """
                INSERT INTO {{tables.teams}}
                    (domain, name, display_name, team_did_key, visibility, created_by, created_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (domain, name) WHERE deleted_at IS NULL DO NOTHING
                RETURNING team_uuid, domain, name, display_name, team_did_key, visibility, created_at
                """,
                domain,
                body.name,
                body.display_name,
                body.team_did_key,
                body.visibility,
                caller_did,
                now,
            )
            if row is None:
                raise HTTPException(status_code=409, detail="Team already exists")
            await _record_team_key_act(tx, request, row["team_uuid"], body.team_did_key)

        return _team_response(row)

    return await write_with_signer_charge(request, write)


class _TeamListingAccess(Enum):
    VISIBLE_TO_READER = auto()
    ALL_TEAMS = auto()


_TEAM_LIST_QUERY = """
    SELECT t.team_uuid, t.domain, t.name, t.display_name,
           t.team_did_key, t.visibility, t.created_at
      FROM {{tables.teams}} t
     WHERE t.domain = $1
       AND t.deleted_at IS NULL
       AND (
           $2::boolean
           OR t.visibility = 'public'
           OR t.team_did_key = $3::text
           OR EXISTS (
               SELECT 1 FROM {{tables.team_certificates}} tc
                WHERE tc.team_uuid = t.team_uuid
                  AND tc.member_did_key = $3::text
                  AND tc.revoked_at IS NULL
           )
       )
       AND ($4::timestamptz IS NULL OR
            (t.created_at, t.team_uuid) > ($4::timestamptz, $5::uuid))
     ORDER BY t.created_at, t.team_uuid
     LIMIT $6
"""


def _team_list_parameters(
    *,
    domain: str,
    access: _TeamListingAccess,
    viewer_did: str | None,
    limit: int,
    cursor: dict[str, Any] | None,
) -> list[object]:
    """Bind the visibility and keyset page from docs/awid-sot.md:670-677.

    The route verifies the reader before binding its DID; only a verified
    trusted-service credential selects ALL_TEAMS. Request values never form SQL.
    """
    cursor_ts: datetime | None = None
    cursor_team_uuid: UUID | None = None
    if cursor is not None:
        cursor_created_at = cursor.get("created_at")
        cursor_uuid_input = cursor.get("team_uuid")
        if not isinstance(cursor_created_at, str) or not isinstance(
            cursor_uuid_input, str
        ):
            raise HTTPException(
                status_code=422,
                detail="Invalid cursor. Restart the team listing without a cursor and retry.",
            )
        try:
            cursor_ts = datetime.fromisoformat(cursor_created_at.replace("Z", "+00:00"))
            if cursor_ts.utcoffset() is None:
                raise ValueError("cursor timestamp requires a timezone")
            cursor_team_uuid = UUID(cursor_uuid_input)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail="Invalid cursor. Restart the team listing without a cursor and retry.",
            ) from exc
    return [
        domain,
        access is _TeamListingAccess.ALL_TEAMS,
        viewer_did,
        cursor_ts,
        cursor_team_uuid,
        limit + 1,
    ]


@router.get(
    "",
    response_model=TeamListResponse,
    dependencies=[Depends(rate_limit_dep("team_list", allow_trusted_service=True))],
)
async def list_teams(
    request: Request,
    domain: str,
    limit: int | None = Query(default=None, ge=1),
    cursor: str | None = Query(default=None),
    db_infra=Depends(get_db),
) -> TeamListResponse:
    db = db_infra.get_manager("aweb")
    try:
        validated_limit, decoded_cursor = validate_pagination_params(limit, cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    access = _TeamListingAccess.VISIBLE_TO_READER
    viewer_did = None
    if _presents_trusted_service_token(request):
        access = _TeamListingAccess.ALL_TEAMS
    else:
        viewer_did = await _signed_reader(request, domain=domain, name=None)
    parameters = _team_list_parameters(
        domain=domain,
        access=access,
        viewer_did=viewer_did,
        limit=validated_limit,
        cursor=decoded_cursor,
    )
    rows = await db.fetch_all(_TEAM_LIST_QUERY, *parameters)
    has_more = len(rows) > validated_limit
    page_rows = rows[:validated_limit]
    next_cursor = None
    if has_more and page_rows:
        last = page_rows[-1]
        next_cursor = encode_cursor(
            {
                "created_at": last["created_at"].isoformat(),
                "team_uuid": str(last["team_uuid"]),
            }
        )

    return TeamListResponse(
        teams=[_team_response(r) for r in page_rows],
        has_more=has_more,
        next_cursor=next_cursor,
    )


@router.get(
    "/{name}",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_dep("team_get", allow_trusted_service=True))],
)
async def get_team(
    request: Request,
    domain: str,
    name: str,
    db_infra=Depends(get_db),
) -> TeamResponse:
    name = _validate_team_name_path(name)
    db = db_infra.get_manager("aweb")
    row = await db.fetch_one(
        """
        SELECT team_uuid, domain, name, display_name, team_did_key, visibility, created_at
        FROM {{tables.teams}}
        WHERE domain = $1 AND name = $2 AND deleted_at IS NULL
        """,
        domain,
        name,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Team not found")
    await _require_team_read_access(
        request,
        db,
        team_uuid=row["team_uuid"],
        team_did_key=row["team_did_key"],
        visibility=row["visibility"],
        domain=domain,
        name=name,
    )
    return _team_response(row)


_TEAM_KEY_ACT_NOT_FOUND = "Team key act not found"


class TeamKeyActResponse(BaseModel):
    team_id: str
    team_did_key: str
    signer_did_key: str
    signed_payload: str
    signature: str


@router.get(
    "/{name}/key-act",
    response_model=TeamKeyActResponse,
    dependencies=[Depends(rate_limit_dep("team_get", allow_trusted_service=True))],
)
async def get_team_key_act(
    domain: str,
    name: str,
    db_infra=Depends(get_db),
) -> TeamKeyActResponse:
    """The namespace controller's latest act naming the team's current key,
    anonymously, for public and private teams.

    Like the certificate-status and team-server reads, it serves relying
    servers that hold no read credential; it shows only the current team key,
    which certificate status already shows, and a namespace controller key.
    The signed bytes are returned exactly as signed (unpadded base64url) so a
    reader verifies them against the controller its own DNS lookup names. An
    unknown team and a team whose current key no stored act names answer the
    same 404.
    """
    name = _validate_team_name_path(name)
    db = db_infra.get_manager("aweb")
    act = await db.fetch_one(
        """
        SELECT a.team_did_key, a.signer_did_key, a.signed_payload, a.signature
        FROM {{tables.team_key_acts}} a
        JOIN {{tables.teams}} t ON t.team_uuid = a.team_uuid AND t.team_did_key = a.team_did_key
        WHERE t.domain = $1 AND t.name = $2 AND t.deleted_at IS NULL
        ORDER BY a.act_id DESC
        LIMIT 1
        """,
        domain,
        name,
    )
    if act is None:
        raise HTTPException(status_code=404, detail=_TEAM_KEY_ACT_NOT_FOUND)
    return TeamKeyActResponse(team_id=build_team_id(domain, name), **dict(act))


@router.delete(
    "/{name}",
    dependencies=[Depends(rate_limit_dep("team_delete", allow_trusted_service=True))],
)
async def delete_team(
    request: Request,
    domain: str,
    name: str,
    body: TeamDeleteRequest | None = None,
    db_infra=Depends(get_db),
) -> dict:
    db = db_infra.get_manager("aweb")
    caller_did = await _verify_signed_request(
        request,
        domain=domain,
        operation="delete_team",
        extra_payload={
            "team_name": name,
        },
    )

    async def write(charge: SignerCharge) -> dict:
        async with db.transaction() as tx:
            await authorize_namespace_write(
                tx,
                charge,
                domain=domain,
                caller_did=caller_did,
                managing="teams",
            )
            row = await tx.fetch_one(
                """
                SELECT team_uuid
                FROM {{tables.teams}}
                WHERE domain = $1 AND name = $2 AND deleted_at IS NULL
                FOR UPDATE
                """,
                domain,
                name,
            )
            if row is None:
                raise HTTPException(status_code=404, detail="Team not found")

            active_cert = await tx.fetch_one(
                """
                SELECT certificate_id
                FROM {{tables.team_certificates}}
                WHERE team_uuid = $1 AND revoked_at IS NULL
                LIMIT 1
                """,
                row["team_uuid"],
            )
            if active_cert is not None:
                raise HTTPException(
                    status_code=409, detail="Team has active certificates"
                )

            # Every certificate is revoked by now, and the rows stay: the team's
            # revocations outlive it (docs/awid-sot.md, revocations).
            now = datetime.now(timezone.utc)
            await tx.execute(
                """
                UPDATE {{tables.teams}}
                SET deleted_at = $2
                WHERE team_uuid = $1 AND deleted_at IS NULL
                """,
                row["team_uuid"],
                now,
            )

        return {
            "deleted": True,
            "team_id": build_team_id(domain, name),
            "domain": domain,
            "name": name,
        }

    return await write_with_signer_charge(request, write)


async def _bounded_rotate_body(request: Request) -> TeamRotateKeyRequest:
    """Read the rotate body with a bound before parsing it.

    The body can carry every re-signed record of the team, so it is streamed
    and refused with 413 past the deploy limit. The bytes are kept on the
    request so the covering controller envelope can hash the same body.
    """
    limit = request.app.state.rotate_max_body_bytes
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > limit:
            raise HTTPException(
                status_code=413,
                detail={
                    "code": "rotation_too_large",
                    "message": "The re-signed record set exceeds the rotate body limit",
                },
            )
    request._body = bytes(raw)
    try:
        return TeamRotateKeyRequest.model_validate_json(request._body)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc


async def _replace_member_certificates(
    tx,
    *,
    team_uuid,
    team_id: str,
    new_team_did_key: str,
    changes: list[MemberCertificateChange],
) -> list[bytes]:
    """In the rotation's transaction, revoke each named active certificate and
    register its replacement: the same member, alias and identity scope,
    signed by the new key."""
    ended_handles: list[bytes] = []
    for change in changes:
        old = await tx.fetch_one(
            """
            SELECT member_did_key, member_did_aw, member_address, alias, identity_scope,
                   standing_handle, standing_handle_ended
            FROM {{tables.team_certificates}}
            WHERE team_uuid = $1 AND certificate_id = $2 AND revoked_at IS NULL
            FOR UPDATE
            """,
            team_uuid,
            change.old_certificate_id,
        )
        if old is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "member_certificate_not_active",
                    "message": f"No active certificate {change.old_certificate_id} in this team",
                },
            )
        cert = _parse_certificate_blob(change.certificate) or {}
        try:
            replacement = CertificateRegisterRequest(
                certificate_id=str(cert.get("certificate_id") or ""),
                member_did_key=old["member_did_key"],
                member_did_aw=old["member_did_aw"],
                member_address=old["member_address"],
                alias=old["alias"],
                identity_scope=old["identity_scope"],
                certificate=change.certificate,
            )
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail="member certificate is not a team certificate"
            ) from exc
        _verify_certificate_blob(
            change.certificate,
            team_id=team_id,
            team_did_key=new_team_did_key,
            body=replacement,
        )
        await tx.execute(
            """
            UPDATE {{tables.team_certificates}} SET revoked_at = NOW()
            WHERE team_uuid = $1 AND certificate_id = $2
            """,
            team_uuid,
            change.old_certificate_id,
        )
        # A replacement carries an ended standing: an ID revocation ends a
        # certificate's standing and leaves it unrevoked, so it reads active
        # and may be named here, and the new key must not bring it back
        # (docs/id-certificates.md, "Revocation authority and cascade").
        await tx.execute(
            """
            INSERT INTO {{tables.team_certificates}}
                (team_uuid, certificate_id, member_did_key, member_did_aw,
                 member_address, alias, identity_scope, certificate, standing_handle,
                 standing_handle_ended)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            """,
            team_uuid,
            replacement.certificate_id,
            replacement.member_did_key,
            replacement.member_did_aw,
            replacement.member_address,
            replacement.alias,
            replacement.identity_scope,
            change.certificate,
            new_handle(),
            bool(old["standing_handle_ended"]),
        )
        if old["standing_handle"] is not None and not old["standing_handle_ended"]:
            ended_handles.append(old["standing_handle"])
    return ended_handles


@router.post(
    "/{name}/rotate",
    response_model=TeamRotateResponse,
    dependencies=[Depends(rate_limit_dep("team_rotate", allow_trusted_service=True))],
)
async def rotate_team_key(
    request: Request,
    domain: str,
    name: str,
    db_infra=Depends(get_db),
) -> TeamRotateResponse:
    body = await _bounded_rotate_body(request)
    db = db_infra.get_manager("aweb")
    caller_did = await _verify_signed_request(
        request,
        domain=domain,
        operation="rotate_team_key",
        extra_payload={
            "name": name,
            "expected_team_did_key": body.expected_team_did_key,
            "new_team_did_key": body.new_team_did_key,
        },
    )

    async def write(charge: SignerCharge) -> TeamRotateResponse:
        async with db.transaction() as tx:
            await authorize_namespace_write(
                tx,
                charge,
                domain=domain,
                caller_did=caller_did,
                managing="teams",
            )
            old_row = await tx.fetch_one(
                """
                SELECT team_uuid, team_did_key FROM {{tables.teams}}
                WHERE domain = $1 AND name = $2 AND deleted_at IS NULL
                FOR UPDATE
                """,
                domain,
                name,
            )
            if old_row is None:
                raise HTTPException(status_code=404, detail="Team not found")
            if old_row["team_did_key"] != body.expected_team_did_key:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "team_key_not_current",
                        "message": "Team key changed",
                    },
                )

            key_changed = old_row["team_did_key"] != body.new_team_did_key
            await apply_resigned_records(
                tx,
                team_uuid=old_row["team_uuid"],
                team_id=build_team_id(domain, name),
                new_team_did_key=body.new_team_did_key,
                resigned=body.resigned_records,
            )
            row = await tx.fetch_one(
                """
                UPDATE {{tables.teams}}
                SET team_did_key = $3, key_tenure = key_tenure + $4::bigint
                WHERE domain = $1 AND name = $2 AND deleted_at IS NULL
                RETURNING team_uuid, domain, name, display_name, team_did_key, visibility, created_at
                """,
                domain,
                name,
                body.new_team_did_key,
                int(key_changed),
            )
            ended_handles: list[bytes] = []
            if key_changed:
                # Retained registrations signed under the old key lose standing.
                # Keep their handles and legacy revocation state for exact readback.
                omitted = await tx.fetch_all(
                    """
                    UPDATE {{tables.team_certificates}}
                    SET standing_handle_ended = TRUE
                    WHERE team_uuid = $1 AND revoked_at IS NULL
                      AND standing_handle IS NOT NULL AND NOT standing_handle_ended
                      AND NOT (certificate_id = ANY($2::text[]))
                    RETURNING standing_handle
                    """,
                    old_row["team_uuid"],
                    [change.old_certificate_id for change in body.member_certificates],
                )
                ended_handles.extend(member["standing_handle"] for member in omitted)
            ended_handles.extend(
                await _replace_member_certificates(
                    tx,
                    team_uuid=old_row["team_uuid"],
                    team_id=build_team_id(domain, name),
                    new_team_did_key=body.new_team_did_key,
                    changes=body.member_certificates,
                )
            )
            await _record_team_key_act(
                tx, request, old_row["team_uuid"], body.new_team_did_key
            )
            # Take the feed head only after all certificate and record locks.
            try:
                await append_invalidations(tx, ended_handles)
            except StandingFeedUnavailableError as exc:
                raise HTTPException(
                    status_code=503, detail="Standing feed position unavailable"
                ) from exc

        resp = _team_response(row)
        return TeamRotateResponse(
            **resp.model_dump(),
            key_changed=key_changed,
        )

    return await write_with_signer_charge(request, write)


def _certificate_already_registered() -> HTTPException:
    return HTTPException(
        status_code=409,
        detail={
            "code": "certificate_already_registered",
            "message": "Certificate already registered",
        },
    )


def _stands(certificate: dict[str, Any], team_did_key: str) -> bool:
    """Whether an unrevoked certificate still makes its holder a member: its ID
    has not ended, and it is signed under the team's present key."""
    if certificate["standing_handle_ended"]:
        return False
    signed = _parse_certificate_blob(certificate["certificate"])
    # A record from before blobs were stored cannot show its key.
    return signed is None or signed.get("team_did_key") == team_did_key


async def _end_replaced_certificate(
    tx, team: dict, body: CertificateRegisterRequest
) -> dict[str, Any] | None:
    """Keep one standing certificate for each member of a team.

    Revokes the one that ``body.replaces`` names and returns it. Refuses
    a name that is not this member's own standing certificate, and a member who
    has a standing certificate that the request does not name.
    """
    # One member is a permanent ID or, without one, a key
    # (migration 010, team_member_identity).
    member = body.member_did_aw or body.member_did_key
    certificates = await tx.fetch_all(
        """
        SELECT certificate_id, alias, member_did_key, member_did_aw, certificate,
               standing_handle, standing_handle_ended,
               {{tables.team_member_identity}}(member_did_aw, member_did_key) = $2
                   AS same_member
        FROM {{tables.team_certificates}}
        WHERE team_uuid = $1 AND revoked_at IS NULL
          AND ({{tables.team_member_identity}}(member_did_aw, member_did_key) = $2
               OR certificate_id = $3)
        ORDER BY issued_at, id
        FOR UPDATE
        """,
        team["team_uuid"],
        member,
        body.replaces,
    )
    standing = [c for c in certificates if _stands(c, team["team_did_key"])]
    replaced = next((c for c in standing if c["certificate_id"] == body.replaces), None)
    if body.replaces is not None:
        own = replaced is not None and (
            replaced["same_member"]
            # Without a permanent ID: their new key, which only this name links
            # to the old one, or the same key, which now has a permanent ID.
            or not replaced["member_did_aw"]
            and (
                not body.member_did_aw
                or replaced["member_did_key"] == body.member_did_key
            )
        )
        if not own:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "replaces_another_member",
                    "message": f"Certificate {body.replaces} is not this member's"
                    " standing certificate in this team; nothing changed",
                },
            )
    for held in standing:
        if held["same_member"] and held is not replaced:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "member_has_certificate",
                    "message": "This member already stands in the team as"
                    f" {held['alias']}, with certificate {held['certificate_id']}."
                    " To issue again, name that certificate in replaces",
                    "alias": held["alias"],
                    "certificate_id": held["certificate_id"],
                },
            )
    if replaced is None:
        return None
    await tx.execute(
        """
        UPDATE {{tables.team_certificates}} SET revoked_at = NOW()
        WHERE team_uuid = $1 AND certificate_id = $2
        """,
        team["team_uuid"],
        body.replaces,
    )
    return replaced


@router.post(
    "/{name}/certificates",
    response_model=CertificateRegisterResponse,
    dependencies=[
        Depends(rate_limit_dep("certificate_register", allow_trusted_service=True))
    ],
)
async def register_certificate(
    request: Request,
    domain: str,
    name: str,
    body: CertificateRegisterRequest,
    db_infra=Depends(get_db),
) -> CertificateRegisterResponse:
    db = db_infra.get_manager("aweb")
    _, team_row = await _require_team_controller(
        request,
        db,
        domain=domain,
        name=name,
        operation="register_certificate",
        capture_namespace=True,
        certificate_id=body.certificate_id,
    )
    await _require_member_address_owned_by_did_aw(
        db,
        member_address=body.member_address,
        member_did_aw=body.member_did_aw,
    )
    team_id = build_team_id(domain, name)
    _verify_certificate_blob(
        body.certificate,
        team_id=team_id,
        team_did_key=team_row["team_did_key"],
        body=body,
    )

    try:
        async with db.transaction() as tx:
            # A namespace or team retired while we waited must resolve as absent.
            await tx.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            await _lock_team_authority(tx, team_row)
            # A request sent again after a lost answer hears that it was done,
            # before its certificate counts as the member's other one.
            if await tx.fetch_value(
                """
                SELECT EXISTS (
                    SELECT 1 FROM {{tables.team_certificates}}
                    WHERE team_uuid = $1 AND certificate_id = $2)
                """,
                team_row["team_uuid"],
                body.certificate_id,
            ):
                raise _certificate_already_registered()
            replaced = await _end_replaced_certificate(tx, team_row, body)
            await tx.execute(
                """
                INSERT INTO {{tables.team_certificates}}
                    (team_uuid, certificate_id, member_did_key, member_did_aw,
                     member_address, alias, identity_scope, certificate,
                     standing_handle, replaces)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                """,
                team_row["team_uuid"],
                body.certificate_id,
                body.member_did_key,
                body.member_did_aw,
                body.member_address,
                body.alias,
                body.identity_scope,
                body.certificate,
                new_handle(),
                body.replaces,
            )
            await _say_at_registration(
                tx,
                domain,
                name,
                body,
                replaced["member_did_key"] if replaced else body.member_did_key,
            )
            if replaced is not None and replaced["standing_handle"] is not None:
                await append_invalidations(tx, [replaced["standing_handle"]])
    except StandingFeedUnavailableError as exc:
        raise HTTPException(
            status_code=503, detail="Standing feed position unavailable"
        ) from exc
    except (QueryError, asyncpg.UniqueViolationError) as exc:
        # A transaction's connection raises asyncpg's error unwrapped.
        cause = exc.__cause__ if isinstance(exc, QueryError) else exc
        if not isinstance(cause, asyncpg.UniqueViolationError):
            raise
        constraint_name = getattr(cause, "constraint_name", "")
        if constraint_name == "idx_team_certificates_alias_active":
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "alias_active",
                    "message": "Alias already active in team",
                },
            )
        raise _certificate_already_registered() from exc

    return CertificateRegisterResponse(
        registered=True, certificate_id=body.certificate_id
    )


@router.post(
    "/{name}/visibility",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_dep("team_update", allow_trusted_service=True))],
)
async def set_team_visibility(
    request: Request,
    domain: str,
    name: str,
    body: TeamVisibilityRequest,
    db_infra=Depends(get_db),
) -> TeamResponse:
    db = db_infra.get_manager("aweb")
    _, team_row = await _require_team_controller(
        request,
        db,
        domain=domain,
        name=name,
        operation="set_team_visibility",
        capture_namespace=True,
        visibility=body.visibility,
    )

    async with db.transaction() as tx:
        await _lock_team_authority(tx, team_row)
        row = await tx.fetch_one(
            """
            UPDATE {{tables.teams}}
            SET visibility = $2
            WHERE team_uuid = $1
            RETURNING team_uuid, domain, name, display_name, team_did_key, visibility, created_at
            """,
            team_row["team_uuid"],
            body.visibility,
        )
    return _team_response(row)


@router.get(
    "/{name}/certificates",
    response_model=CertificateListResponse,
    dependencies=[
        Depends(rate_limit_dep("certificate_list", allow_trusted_service=True))
    ],
)
async def list_certificates(
    request: Request,
    domain: str,
    name: str,
    active_only: bool = Query(default=False),
    since: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1),
    cursor: str | None = Query(default=None),
    db_infra=Depends(get_db),
) -> CertificateListResponse:
    db = db_infra.get_manager("aweb")

    # Resolve internal team UUID.
    team_row = await db.fetch_one(
        "SELECT team_uuid, team_did_key, visibility FROM {{tables.teams}}"
        " WHERE domain = $1 AND name = $2 AND deleted_at IS NULL",
        domain,
        name,
    )
    if team_row is None:
        raise HTTPException(status_code=404, detail="Team not found")
    await _require_team_read_access(
        request,
        db,
        team_uuid=team_row["team_uuid"],
        team_did_key=team_row["team_did_key"],
        visibility=team_row["visibility"],
        domain=domain,
        name=name,
    )

    try:
        validated_limit, decoded_cursor = validate_pagination_params(limit, cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    where_clauses = ["tc.team_uuid = $1"]
    params: list[object] = [team_row["team_uuid"]]

    if active_only:
        where_clauses.append("tc.revoked_at IS NULL")

    if since is not None:
        try:
            since_ts = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Invalid since timestamp"
            ) from exc
        params.append(since_ts)
        where_clauses.append(f"tc.issued_at > ${len(params)}::timestamptz")

    if decoded_cursor is not None:
        cursor_issued_at = decoded_cursor.get("issued_at")
        cursor_id = decoded_cursor.get("id")
        if not isinstance(cursor_issued_at, str) or not isinstance(cursor_id, str):
            raise HTTPException(status_code=400, detail="Invalid cursor")
        try:
            cursor_ts = datetime.fromisoformat(cursor_issued_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid cursor") from exc
        params.extend([cursor_ts, cursor_id])
        where_clauses.append(
            f"(tc.issued_at, tc.id) > (${len(params) - 1}::timestamptz, ${len(params)}::uuid)"
        )

    params.append(validated_limit + 1)
    query = (
        "SELECT tc.id, tc.certificate_id, tc.member_did_key, tc.member_did_aw, tc.member_address,"
        " tc.alias, tc.identity_scope, tc.issued_at, tc.revoked_at, t.domain, t.name"
        " FROM {{tables.team_certificates}} tc"
        " JOIN {{tables.teams}} t ON t.team_uuid = tc.team_uuid"
        " WHERE " + " AND ".join(where_clauses) + f" ORDER BY tc.issued_at, tc.id"
        f" LIMIT ${len(params)}"
    )
    rows = await db.fetch_all(query, *params)
    has_more = len(rows) > validated_limit
    page_rows = rows[:validated_limit]
    next_cursor = None
    if has_more and page_rows:
        last = page_rows[-1]
        next_cursor = encode_cursor(
            {
                "issued_at": last["issued_at"].isoformat(),
                "id": str(last["id"]),
            }
        )

    return CertificateListResponse(
        certificates=[_cert_response(r) for r in page_rows],
        has_more=has_more,
        next_cursor=next_cursor,
    )


@router.get(
    "/{name}/members/{alias}",
    response_model=TeamMemberReferenceResponse,
    dependencies=[
        Depends(rate_limit_dep("team_member_get", allow_trusted_service=True))
    ],
)
async def get_team_member(
    request: Request,
    domain: str,
    name: str,
    alias: str,
    db_infra=Depends(get_db),
) -> TeamMemberReferenceResponse:
    db = db_infra.get_manager("aweb")
    team_row = await db.fetch_one(
        "SELECT team_uuid, team_did_key, visibility FROM {{tables.teams}}"
        " WHERE domain = $1 AND name = $2 AND deleted_at IS NULL",
        domain,
        name,
    )
    if team_row is None:
        raise HTTPException(status_code=404, detail="Team member not found")
    await _require_team_read_access(
        request,
        db,
        team_uuid=team_row["team_uuid"],
        team_did_key=team_row["team_did_key"],
        visibility=team_row["visibility"],
        domain=domain,
        name=name,
    )

    row = await db.fetch_one(
        """
        SELECT tc.certificate_id, tc.member_did_key, tc.member_did_aw,
               tc.member_address, tc.alias, tc.identity_scope, tc.issued_at
        FROM {{tables.team_certificates}} tc
        WHERE tc.team_uuid = $1
          AND tc.alias = $2
          AND tc.revoked_at IS NULL
        ORDER BY tc.issued_at DESC, tc.id DESC
        LIMIT 1
        """,
        team_row["team_uuid"],
        alias,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Team member not found")
    return TeamMemberReferenceResponse(
        team_id=build_team_id(domain, name),
        certificate_id=row["certificate_id"],
        member_did_key=row["member_did_key"],
        member_did_aw=row["member_did_aw"],
        member_address=row["member_address"],
        alias=row["alias"],
        identity_scope=row["identity_scope"],
        issued_at=row["issued_at"].isoformat(),
    )


@router.get(
    "/{name}/certificates/{certificate_id}/status",
    response_model=CertificateStatusResponse,
    dependencies=[
        Depends(rate_limit_dep("certificate_status", allow_trusted_service=True))
    ],
)
async def certificate_status(
    domain: str,
    name: str,
    certificate_id: str,
    db_infra=Depends(get_db),
) -> CertificateStatusResponse:
    """Public facts for one published certificate, including on private teams.

    Active means not revoked; callers must still verify the presented certificate
    against the current team key. A rotation invalidates old-key signatures.

    A certificate id has one answer, the revocation list's: it is revoked if
    any team ever created under this domain and name revoked it, so deleting
    the team, creating it again and registering the id again does not make it
    active (docs/awid-sot.md, revocations). The live team answers for a
    certificate no generation revoked.
    """
    db = db_infra.get_manager("aweb")
    row = await db.fetch_one(
        """
        SELECT t.team_did_key, tc.member_did_aw, tc.member_did_key,
               {{tables.first_team_certificate_revocation}}($1, $2, $3) AS first_revoked_at,
               (SELECT {{tables.team_certificate_replaced_by}}(r.id)
                FROM {{tables.team_certificates}} r
                WHERE r.revoked_domain = $1 AND r.revoked_team_name = $2
                  AND r.certificate_id = $3 AND r.revoked_at IS NOT NULL
                ORDER BY r.revoked_at
                LIMIT 1) AS replaced_by
        FROM {{tables.team_certificates}} tc
        JOIN {{tables.teams}} t ON t.team_uuid = tc.team_uuid
        WHERE t.domain = $1 AND t.name = $2 AND t.deleted_at IS NULL
          AND tc.certificate_id = $3
        """,
        domain,
        name,
        certificate_id,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Certificate not found")
    revoked_at = row["first_revoked_at"]
    did_key = row["member_did_key"]
    counts = None
    if await has_words(db, domain, name):
        keys = await member_keys(
            db, domain, name, did_aw=row["member_did_aw"], did_key=did_key
        )
        words = await read_words(db, domain, name, keys)
        counts = key_times(words, key_log=keys.log).get(did_key)
    return CertificateStatusResponse(
        team_id=build_team_id(domain, name),
        team_did_key=row["team_did_key"],
        status="revoked" if revoked_at is not None else "active",
        revoked_at=revoked_at.isoformat() if revoked_at is not None else None,
        replaced_by=row["replaced_by"],
        not_trusted_since=None if counts is None else counts.since.isoformat(),
        said_at=None if counts is None else counts.word.said_at.isoformat(),
    )


class TeamServerRecordBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record: dict
    signature: str = Field(..., min_length=1, max_length=256)


_TEAM_SERVER_NOT_FOUND = "Team server record not found"
_TEAM_SERVER_MAX_BODY_BYTES = 8192
# A record that does not verify against an existing team's current key answers
# exactly like an unknown team, so a publish attempt never reveals that a
# private team exists. Only a verified record gets a distinct refusal.
_TEAM_SERVER_UNVERIFIED_CODES = frozenset(
    {"record_invalid", "team_mismatch", "team_server_key_mismatch", "signature_invalid"}
)


def _team_server_not_found() -> HTTPException:
    return HTTPException(status_code=404, detail=_TEAM_SERVER_NOT_FOUND)


def _team_server_refusal(code: str) -> HTTPException:
    if code in _TEAM_SERVER_UNVERIFIED_CODES:
        return _team_server_not_found()
    return HTTPException(status_code=409 if code == "not_newer" else 422, detail=code)


async def _team_server_body(request: Request) -> TeamServerRecordBody:
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _TEAM_SERVER_MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body too large")
    try:
        return TeamServerRecordBody.model_validate(json.loads(bytes(body)))
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail="request body must be {record, signature}"
        ) from exc


@router.put(
    "/{name}/server",
    response_model=TeamServerRecordBody,
    dependencies=[
        Depends(rate_limit_dep("team_server_publish", allow_trusted_service=True))
    ],
)
async def publish_team_server(
    request: Request,
    domain: str,
    name: str,
    db_infra=Depends(get_db),
) -> TeamServerRecordBody:
    """Store the team's aweb.team-server/1 record.

    The record's own team-key signature is the authority; no request
    signature is needed. Only a record signed by the current team key and
    newer than the stored one replaces it; resending the stored record is
    accepted unchanged.
    """
    _validate_team_name_path(name)
    body = await _team_server_body(request)
    db = db_infra.get_manager("aweb")

    async def write(charge: SignerCharge) -> TeamServerRecordBody:
        async with db.transaction() as tx:
            team = await tx.fetch_one(
                """
                SELECT team_uuid, team_did_key FROM {{tables.teams}}
                WHERE domain = $1 AND name = $2 AND deleted_at IS NULL
                FOR UPDATE
                """,
                domain,
                name,
            )
            if team is None:
                raise _team_server_not_found()
            try:
                verified = verify_team_server_record(
                    body.record,
                    body.signature,
                    team_id=build_team_id(domain, name),
                    current_team_did_key=team["team_did_key"],
                    now=datetime.now(timezone.utc),
                )
            except TeamServerRecordError as exc:
                raise _team_server_refusal(exc.code) from exc
            try:
                validate_delivery_origin(verified.audience)
            except ValueError as exc:
                raise _team_server_refusal("server_url_invalid") from exc
            record_json = canonical_json_bytes(body.record).decode("utf-8")
            stored = await tx.fetch_one(
                """
                SELECT record_json, signature, issued_at FROM {{tables.team_server_records}}
                WHERE team_uuid = $1
                FOR UPDATE
                """,
                team["team_uuid"],
            )
            if stored is not None:
                if (
                    stored["record_json"] == record_json
                    and stored["signature"] == body.signature
                ):
                    return body
                if verified.issued_at <= stored["issued_at"]:
                    raise _team_server_refusal("not_newer")
            # Anyone can resend a published record, so only a new one is the team's.
            await charge(f"team:{team['team_uuid']}")
            await tx.execute(
                """
                INSERT INTO {{tables.team_server_records}} (
                    team_uuid, record_json, signature, team_did_key, server_url, issued_at, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, NOW())
                ON CONFLICT (team_uuid) DO UPDATE SET
                    record_json = EXCLUDED.record_json,
                    signature = EXCLUDED.signature,
                    team_did_key = EXCLUDED.team_did_key,
                    server_url = EXCLUDED.server_url,
                    issued_at = EXCLUDED.issued_at,
                    updated_at = NOW()
                """,
                team["team_uuid"],
                record_json,
                body.signature,
                verified.team_did_key,
                verified.server_url,
                verified.issued_at,
            )
        return body

    return await write_with_signer_charge(request, write)


@router.get(
    "/{name}/server",
    response_model=TeamServerRecordBody,
    dependencies=[
        Depends(rate_limit_dep("team_server_get", allow_trusted_service=True))
    ],
)
async def get_team_server(
    domain: str,
    name: str,
    db_infra=Depends(get_db),
) -> TeamServerRecordBody:
    """The team's stored aweb.team-server/1 record, anonymously, for public and private teams.

    The answer is the record exactly as signed. Callers verify it against the
    team's current key. An unknown team and a team without a record answer the
    same 404.
    """
    db = db_infra.get_manager("aweb")
    row = await db.fetch_one(
        """
        SELECT r.record_json, r.signature
        FROM {{tables.team_server_records}} r
        JOIN {{tables.teams}} t ON t.team_uuid = r.team_uuid
        WHERE t.domain = $1 AND t.name = $2 AND t.deleted_at IS NULL
        """,
        domain,
        name,
    )
    if row is None:
        raise HTTPException(status_code=404, detail=_TEAM_SERVER_NOT_FOUND)
    return TeamServerRecordBody(
        record=json.loads(row["record_json"]), signature=row["signature"]
    )


@router.get(
    "/{name}/certificates/{certificate_id}",
    response_model=CertificateFetchResponse,
    dependencies=[
        Depends(rate_limit_dep("certificate_fetch", allow_trusted_service=True))
    ],
)
async def fetch_certificate(
    request: Request,
    response: Response,
    domain: str,
    name: str,
    certificate_id: str,
    db_infra=Depends(get_db),
) -> CertificateFetchResponse:
    caller_did = await _signed_reader(request, domain=domain, name=name)
    if caller_did is None:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    db = db_infra.get_manager("aweb")
    clock = app_clock(request.app)
    signer: StandingSigner | None = request.app.state.standing_signer
    observed = clock() if signer is not None else None

    # Credential, permanent revocation and feed head share one snapshot.
    row = await db.fetch_one(
        """
        SELECT tc.certificate_id, tc.member_did_key, tc.member_did_aw,
               tc.member_address, tc.alias, tc.identity_scope, tc.issued_at,
               tc.revoked_at, tc.certificate, t.domain, t.name, t.team_did_key,
               tc.standing_handle, tc.standing_handle_ended,
               feed.position AS standing_cut,
               CASE WHEN $4 THEN
                   {{tables.first_team_certificate_revocation}}($1, $2, $3)
               END AS first_revoked_at
        FROM {{tables.team_certificates}} tc
        JOIN {{tables.teams}} t ON t.team_uuid = tc.team_uuid
        LEFT JOIN {{tables.standing_feed_head}} feed ON feed.singleton
        WHERE t.domain = $1
          AND t.name = $2
          AND t.deleted_at IS NULL
          AND tc.certificate_id = $3
        LIMIT 1
        """,
        domain,
        name,
        certificate_id,
        signer is not None,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Certificate not found")

    if caller_did != row["member_did_key"]:
        raise HTTPException(
            status_code=403, detail="Certificate is not readable by this DID"
        )
    if row["revoked_at"] is not None:
        raise HTTPException(status_code=409, detail="Certificate has been revoked")

    certificate = (row["certificate"] or "").strip()
    if not certificate:
        raise HTTPException(
            status_code=409,
            detail="Certificate blob is not available; reissue and register a blob-backed certificate",
        )

    cert = _cert_response(row)
    standing = None
    if signer is not None and observed is not None:
        standing = _fetched_member_standing(
            row, cert, certificate, signer=signer, observed=observed, clock=clock
        )
    if standing is not None:
        response.headers["Cache-Control"] = "no-store"
    return CertificateFetchResponse(
        **cert.model_dump(), certificate=certificate, standing=standing
    )


def _fetched_member_standing(
    row: dict[str, Any],
    cert: CertificateResponse,
    blob: str,
    *,
    signer: StandingSigner,
    observed: datetime,
    clock: Clock,
) -> MemberStandingStatement | None:
    handle = row["standing_handle"]
    cut = row["standing_cut"]
    if (
        handle is None
        or row["standing_handle_ended"]
        or cut is None
        or row["first_revoked_at"] is not None
    ):
        return None
    try:
        checked = verify_team_certificate_claims(
            blob, subject_did_key=cert.member_did_key, team_did_key=row["team_did_key"]
        )
    except TeamCertificateError:
        return None
    if (
        checked.claims["team_id"] != cert.team_id
        or checked.claims["certificate_id"] != cert.certificate_id
    ):
        return None
    return sign_member_standing(
        signer,
        certificate_sha256=checked.fingerprint,
        member_did_key=checked.claims["member_did_key"],
        handle=handle,
        cut=cut,
        observed=observed,
        clock=clock,
    )


def _key_trust(times: dict[str, KeyTime | None]) -> list[KeyTrust]:
    return [
        KeyTrust(
            did_key=key,
            not_trusted_since=None if found is None else found.since.isoformat(),
            said_at=None if found is None else found.word.said_at.isoformat(),
        )
        for key, found in times.items()
    ]


def _invalid_cutoff(message: str, counts: KeyTime | None) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail={
            "code": "invalid_cutoff",
            "message": message,
            "not_trusted_since": None if counts is None else counts.since.isoformat(),
        },
    )


async def _say_trust_again(
    words: KeyWords, keys: MemberKeys, said: list[TrustAgain], certificate_id: str
) -> None:
    for again in said:
        since = None if again.since is None else _wire_time(again.since)
        if since is not None and since > await words.now():
            raise _invalid_cutoff("The time is in the future; nothing changed", None)
        if again.did_key not in keys:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "not_this_members_key",
                    "message": f"{again.did_key} is not a key of this member;"
                    " nothing changed",
                },
            )
        await words.say(
            keys,
            WordKind.TRUST_AGAIN,
            again.did_key,
            since=since,
            certificate_id=certificate_id,
        )


async def _say_effective_from(
    words: KeyWords, keys: MemberKeys, did_key: str, said: str, certificate_id: str
) -> None:
    since = _wire_time(said)
    counts = (await words.times(keys)).get(did_key)
    if since > await words.now() or (counts is not None and since > counts.since):
        raise _invalid_cutoff(
            "The time is in the future, or later than the one that counts for"
            " this key; nothing changed. To correct a time to a later one, say"
            " it with trust_again",
            counts,
        )
    if counts is None or since < counts.since:
        await words.say(
            keys,
            WordKind.EFFECTIVE_FROM,
            did_key,
            since=since,
            certificate_id=certificate_id,
        )


async def _say_at_revocation(
    tx, domain: str, name: str, certificate, body: CertificateRevokeRequest
) -> list[KeyTrust]:
    """What the request says of the member's keys, and the times that count then.

    ``trust_again`` comes first: one request can take a mistyped time back and
    give the right one."""
    did_key = certificate["member_did_key"]
    keys = await member_keys(
        tx, domain, name, did_aw=certificate["member_did_aw"], did_key=did_key
    )
    words = KeyWords(tx, domain, name)
    await words.hold()
    await _say_trust_again(words, keys, body.trust_again, body.certificate_id)
    if body.effective_from is not None:
        await _say_effective_from(
            words, keys, did_key, body.effective_from, body.certificate_id
        )
    if not any(word.did_key for word in await words.of(keys)):
        return []
    return _key_trust(await words.times(keys))


async def _say_at_registration(
    tx, domain: str, name: str, body: CertificateRegisterRequest, replaced_key: str
) -> None:
    """What a certificate that was just registered says of its member's keys.

    The replaced key gets its time first, and the new one is named after it: so
    it takes that time over. A key for which a time counts is refused, unless
    the request says of that key what the team trusts."""
    said = body.effective_from is not None or body.trust_again
    if not said and not await has_words(tx, domain, name):
        return
    keys = await member_keys(
        tx,
        domain,
        name,
        did_aw=body.member_did_aw,
        did_key=body.member_did_key,
        naming=body.certificate_id,
    )
    words = KeyWords(tx, domain, name)
    if body.effective_from is not None:
        await _say_effective_from(
            words, keys, replaced_key, body.effective_from, str(body.replaces)
        )
    await _say_trust_again(words, keys, body.trust_again, body.certificate_id)
    counts = (await words.times(keys)).get(body.member_did_key)
    if counts is not None and all(
        again.did_key != body.member_did_key for again in body.trust_again
    ):
        raise HTTPException(
            status_code=409,
            detail={
                "code": "member_not_trusted",
                "message": f"The team does not trust {body.member_did_key} since"
                f" {counts.since.isoformat()}; nothing changed. If the key is the"
                " member's own, say so with trust_again",
                "did_key": body.member_did_key,
                "not_trusted_since": counts.since.isoformat(),
            },
        )
    await words.name(keys, body.member_did_key, body.certificate_id)


@router.post(
    "/{name}/certificates/revoke",
    response_model=CertificateRevokeResponse,
    dependencies=[
        Depends(rate_limit_dep("certificate_revoke", allow_trusted_service=True))
    ],
)
async def revoke_certificate(
    request: Request,
    domain: str,
    name: str,
    body: CertificateRevokeRequest,
    db_infra=Depends(get_db),
) -> CertificateRevokeResponse:
    db = db_infra.get_manager("aweb")
    caller_did, team_row = await _require_team_controller(
        request,
        db,
        domain=domain,
        name=name,
        operation="revoke_certificate",
        certificate_id=body.certificate_id,
    )

    try:
        async with db.transaction() as tx:
            # The signer must still be the team's key when the revocation is
            # written. FOR SHARE waits for a rotation's or delete's FOR UPDATE
            # on the same team row and lets revocations proceed together.
            # Lock order, as rotation and delete: the team row, then the
            # certificate row, then the standing feed head.
            locked = await tx.fetch_one(
                """
                SELECT team_did_key FROM {{tables.teams}}
                WHERE team_uuid = $1 AND deleted_at IS NULL
                FOR SHARE
                """,
                team_row["team_uuid"],
            )
            if locked is None:
                raise HTTPException(status_code=404, detail="Team not found")
            if locked["team_did_key"] != caller_did:
                raise HTTPException(
                    status_code=403,
                    detail="Only the team controller can perform this action",
                )
            row = await tx.fetch_one(
                """
                UPDATE {{tables.team_certificates}}
                SET revoked_at = NOW()
                WHERE team_uuid = $1 AND certificate_id = $2 AND revoked_at IS NULL
                RETURNING member_did_key, member_did_aw, revoked_at,
                    CASE WHEN NOT standing_handle_ended THEN standing_handle END
                    AS standing_handle
                """,
                team_row["team_uuid"],
                body.certificate_id,
            )
            if row is not None and body.trust_again:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "certificate_not_revoked",
                        "message": "trust_again is said on a revoked certificate, or in"
                        " a new one; nothing changed",
                    },
                )
            if row is None:
                row = await tx.fetch_one(
                    """
                    SELECT member_did_key, member_did_aw, revoked_at,
                           NULL::bytea AS standing_handle
                    FROM {{tables.team_certificates}}
                    WHERE team_uuid = $1 AND certificate_id = $2
                    """,
                    team_row["team_uuid"],
                    body.certificate_id,
                )
                if row is None:
                    raise HTTPException(status_code=404, detail="Certificate not found")
                if body.effective_from is None and not body.trust_again:
                    raise HTTPException(
                        status_code=409, detail="Certificate already revoked"
                    )
            keys = await _say_at_revocation(tx, domain, name, row, body)
            if row["standing_handle"] is not None:
                await append_invalidations(tx, [row["standing_handle"]])
    except StandingFeedUnavailableError as exc:
        raise HTTPException(
            status_code=503, detail="Standing feed position unavailable"
        ) from exc

    return CertificateRevokeResponse(
        revoked=True,
        certificate_id=body.certificate_id,
        revoked_at=row["revoked_at"].isoformat(),
        keys=keys,
    )


@router.get(
    "/{name}/revocations",
    response_model=RevocationListResponse,
    # Backends poll this route per team per revocation-cache TTL (60s)
    # as the input to membership
    # enforcement, and a 429 here becomes a fail-closed 503 on every
    # authenticated request they serve for the team. A backend presenting the
    # configured service token bypasses the per-IP bucket, the same exemption
    # did_key/did_addresses already use; anonymous callers keep the limit.
    dependencies=[
        Depends(rate_limit_dep("revocation_list", allow_trusted_service=True))
    ],
)
async def list_revocations(
    request: Request,
    domain: str,
    name: str,
    since: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1),
    cursor: str | None = Query(default=None),
    after: str | None = Query(default=None),
    db_infra=Depends(get_db),
) -> RevocationListResponse:
    db = db_infra.get_manager("aweb")

    team_row = await db.fetch_one(
        "SELECT team_uuid, team_did_key, visibility FROM {{tables.teams}}"
        " WHERE domain = $1 AND name = $2 AND deleted_at IS NULL",
        domain,
        name,
    )
    if team_row is None:
        raise HTTPException(status_code=404, detail="Team not found")
    # The aweb server's revocation enforcement fetches this route
    # server-to-server with AWID_SERVICE_TOKEN; the token passes the gate for
    # private teams, so enforcement keeps working when a team goes private.
    await _require_team_read_access(
        request,
        db,
        team_uuid=team_row["team_uuid"],
        team_did_key=team_row["team_did_key"],
        visibility=team_row["visibility"],
        domain=domain,
        name=name,
    )

    try:
        decoded_cursor = decode_cursor(cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        decoded_after = decode_cursor(after)
    except ValueError:
        # Not a position of this list: the answer is the whole list.
        decoded_after = None
    validated_limit = min(limit or _REVOCATION_PAGE_ROWS, _REVOCATION_PAGE_ROWS)

    # The position before the page: whatever commits between the two reads is
    # above it, and is read next time.
    listed = await db.fetch_one(
        "SELECT l.list_id, l.position, p.mark FROM {{tables.team_revocation_lists}} l"
        " JOIN {{tables.team_revocation_positions}} p"
        " ON p.list_id = l.list_id AND p.position = l.position"
        " WHERE l.domain = $1 AND l.team_name = $2",
        domain,
        name,
    )
    from_position = await _position_in(db, listed, decoded_after)
    position = None
    if listed is not None:
        position = encode_cursor(await _list_position(db, listed, listed["position"]))

    # A revocation is one-way: the list covers every team ever created under
    # this domain and name, so deleting a team or its namespace and creating
    # the team again does not revive a revoked certificate (docs/awid-sot.md,
    # revocations). Every revoked row carries its team's domain and name
    # (set_team_certificate_revocation_scope; no route changes a team's
    # domain or name), so those two columns select exactly the revocations
    # of every such team, and idx_team_certificates_revocation_page
    # serves each page in order.
    where_clauses = [
        "revoked_domain = $1",
        "revoked_team_name = $2",
        "revoked_at IS NOT NULL",
    ]
    params: list[object] = [domain, name]

    if from_position is not None:
        params.append(from_position)
        where_clauses.append(f"revocation_position > ${len(params)}::bigint")

    if since is not None:
        try:
            since_ts = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Invalid since timestamp"
            ) from exc
        params.append(since_ts)
        where_clauses.append(f"revoked_at > ${len(params)}::timestamptz")

    # The words come after the last revocation, in their own order.
    words_from = decoded_cursor.get("words_from") if decoded_cursor else None
    if words_from is not None and type(words_from) is not int:
        raise HTTPException(status_code=400, detail="Invalid cursor")

    # Pagination orders by (revoked_at, id): a mass revocation (team rotation)
    # stamps many rows with one revoked_at, so a timestamp-only cursor would
    # drop rows at page boundaries — the exact rows a verifier most needs.
    if words_from is not None:
        where_clauses.append("FALSE")
    elif decoded_cursor is not None and from_position is not None:
        last_position = await _position_in(db, listed, decoded_cursor)
        last_id = decoded_cursor.get("id")
        if last_position is None or not isinstance(last_id, str):
            raise HTTPException(status_code=400, detail="Invalid cursor")
        params.extend([last_position, last_id])
        where_clauses.append(
            f"(revocation_position, id) > (${len(params) - 1}::bigint, ${len(params)}::uuid)"
        )
    elif decoded_cursor is not None:
        cursor_revoked_at = decoded_cursor.get("revoked_at")
        cursor_id = decoded_cursor.get("id")
        if not isinstance(cursor_revoked_at, str) or not isinstance(cursor_id, str):
            raise HTTPException(status_code=400, detail="Invalid cursor")
        try:
            cursor_ts = datetime.fromisoformat(cursor_revoked_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid cursor") from exc
        params.extend([cursor_ts, cursor_id])
        where_clauses.append(
            f"(revoked_at, id) > (${len(params) - 1}::timestamptz, ${len(params)}::uuid)"
        )

    params.append(validated_limit + 1)
    order = "revoked_at" if from_position is None else "revocation_position"
    query = (
        "SELECT id, certificate_id, revoked_at, revocation_position,"
        " {{tables.team_certificate_replaced_by}}(id) AS replaced_by"
        " FROM {{tables.team_certificates}}"
        " WHERE " + " AND ".join(where_clauses) + f" ORDER BY {order}, id"
        f" LIMIT ${len(params)}"
    )
    rows = await db.fetch_all(query, *params)
    has_more = len(rows) > validated_limit
    page_rows = rows[:validated_limit]
    next_cursor = None
    if has_more and page_rows:
        last = page_rows[-1]
        if from_position is not None:
            next_cursor = encode_cursor(
                await _list_position(db, listed, last["revocation_position"])
                | {"id": str(last["id"])}
            )
        else:
            next_cursor = encode_cursor(
                {
                    "revoked_at": last["revoked_at"].isoformat(),
                    "id": str(last["id"]),
                }
            )

    # A word is in the list from its position on, as a revocation is; ``since``
    # is the released readers', who read no words.
    page_words = []
    if not has_more and since is None:
        room = validated_limit - len(page_rows)
        found = await db.fetch_all(
            """
            SELECT word_id, kind, did_key, since, change_id, certificate_id,
                   said_at, ordinal
            FROM {{tables.team_key_words}}
            WHERE domain = $1 AND team_name = $2
              AND position > $3 AND ordinal > $4
            ORDER BY ordinal
            LIMIT $5
            """,
            domain,
            name,
            from_position or 0,
            words_from or 0,
            room + 1,
        )
        page_words = found[:room]
        if len(found) > room:
            has_more = True
            last_word = page_words[-1]["ordinal"] if page_words else words_from or 0
            next_cursor = encode_cursor({"words_from": last_word})

    return RevocationListResponse(
        key_words=[_key_word_entry(row) for row in page_words],
        revocations=[
            RevocationEntry(
                certificate_id=r["certificate_id"],
                revoked_at=r["revoked_at"].isoformat(),
                replaced_by=r["replaced_by"],
            )
            for r in page_rows
        ],
        has_more=has_more,
        next_cursor=next_cursor,
        position=position,
        after=after if from_position is not None else None,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _position_mark(db, listed, position: int) -> str | None:
    if position == listed["position"]:
        return str(listed["mark"])
    mark = await db.fetch_value(
        "SELECT mark FROM {{tables.team_revocation_positions}}"
        " WHERE list_id = $1 AND position = $2",
        listed["list_id"],
        position,
    )
    return None if mark is None else str(mark)


async def _list_position(db, listed, position: int) -> dict[str, Any]:
    """A position in one list; it reaches the reader encoded, and opaque."""
    return {
        "list": str(listed["list_id"]),
        "position": position,
        "mark": await _position_mark(db, listed, position),
    }


async def _position_in(db, listed, given: dict | None) -> int | None:
    """The position ``given`` names in this list, or None.

    None for every position but one that this list took and still has the mark
    of. A registry that was rebuilt, or that lost its newest writes, may have
    taken the same number for another change; the reader gets the whole list.
    """
    if listed is None or given is None or given.get("list") != str(listed["list_id"]):
        return None
    position = given.get("position")
    if type(position) is not int or not 0 <= position <= listed["position"]:
        return None
    mark = given.get("mark")
    if mark is None or mark != await _position_mark(db, listed, position):
        return None
    return position


def _key_word_entry(row) -> KeyWordEntry:
    word = word_of(row)
    return KeyWordEntry(
        id=word.id,
        kind=word.kind,
        did_key=word.did_key,
        since=None if word.since is None else word.since.isoformat(),
        change=word.change,
        certificate_id=row["certificate_id"],
        said_at=word.said_at.isoformat(),
    )


def _team_response(row) -> TeamResponse:
    return TeamResponse(
        team_id=build_team_id(row["domain"], row["name"]),
        domain=row["domain"],
        name=row["name"],
        display_name=row["display_name"],
        team_did_key=row["team_did_key"],
        visibility=row["visibility"],
        created_at=row["created_at"].isoformat(),
    )


def _cert_response(row) -> CertificateResponse:
    return CertificateResponse(
        team_id=build_team_id(row["domain"], row["name"]),
        certificate_id=row["certificate_id"],
        member_did_key=row["member_did_key"],
        member_did_aw=row["member_did_aw"],
        member_address=row["member_address"],
        alias=row["alias"],
        identity_scope=row["identity_scope"],
        issued_at=row["issued_at"].isoformat(),
        revoked_at=row["revoked_at"].isoformat() if row["revoked_at"] else None,
    )
