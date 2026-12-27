"""Identity session grants: mint, list, and revoke.

Grants are scoped, revocable credentials derived from a durable
identity. Minting, listing and revocation require the subject's ordinary
team-certificate auth, and the scheme guard below rejects a grant's header
before certificate auth runs. One act is a grant's own: it can revoke itself.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from awid.dns_auth import validate_did_key
from aweb.grant_expiry import add_years, expiry_label, never_expires
from aweb.deps import get_db, get_redis
from aweb.identity_grant_auth import (
    GRANT_AUTH_SCHEME,
    GRANT_SCOPES,
    verify_grant_ending_itself,
)
from aweb.identity_grant_status import effective_grant_status, grant_status
from aweb.member_team_key import current_member_sql, member_key_columns_sql
from aweb.presence_due import note_presence
from aweb.team_auth_deps import TeamIdentity, get_live_team_identity, get_team_identity

router = APIRouter(prefix="/v1/identity-grants", tags=["identity-grants"])

GRANT_TTL_MIN_SECONDS = 60
GRANT_TTL_MAX_SECONDS = 2592000  # 30 days
GRANT_REFUSED_DETAIL = "a grant cannot mint, list or inspect grants"


class GrantMintRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    grant_did_key: str = Field(..., min_length=1, max_length=512)
    scopes: list[str] = Field(..., min_length=1)
    ttl_seconds: (
        Annotated[int, Field(ge=GRANT_TTL_MIN_SECONDS, le=GRANT_TTL_MAX_SECONDS)]
        | Literal["never"]
        | None
    ) = None
    label: Optional[str] = Field(None, max_length=200)

    @field_validator("grant_did_key")
    @classmethod
    def grant_did_key_must_be_did_key(cls, value: str) -> str:
        return validate_did_key(value)

    @field_validator("scopes")
    @classmethod
    def scopes_must_be_known(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for raw in values:
            scope = (raw or "").strip()
            if scope not in GRANT_SCOPES:
                raise ValueError(f"invalid scope {raw!r}")
            if scope not in normalized:
                normalized.append(scope)
        return normalized


class GrantView(BaseModel):
    grant_id: str
    team_id: str
    subject_alias: str
    subject_did_aw: Optional[str]
    grant_did_key: str
    scopes: list[str]
    issued_at: str
    expires_at: str


class GrantListItem(GrantView):
    label: Optional[str]
    status: str
    revoked_at: Optional[str]


class GrantStatusView(GrantListItem):
    effective_status: str
    status_detail: Optional[str] = None
    last_checked_at: str


def _is_grant_request(request: Request) -> bool:
    authorization = request.headers.get("Authorization") or ""
    return authorization.lstrip().startswith(GRANT_AUTH_SCHEME)


def reject_grant_scheme(request: Request) -> None:
    if _is_grant_request(request):
        raise HTTPException(status_code=403, detail=GRANT_REFUSED_DETAIL)


@dataclass(frozen=True)
class GrantRevoker:
    """The subject whose grant ends, and whether the grant itself asked."""

    team_id: str
    agent_id: str
    alias: str
    by_the_grant: bool = False


async def grant_revoker(
    grant_id: str, request: Request, db=Depends(get_db)
) -> GrantRevoker:
    """The subject by certificate, or the named grant by its own session key."""
    if _is_grant_request(request):
        row = await verify_grant_ending_itself(
            request, db, grant_id=_grant_id(grant_id)
        )
        return GrantRevoker(
            team_id=row["team_id"],
            agent_id=str(row["agent_id"]),
            alias=row["alias"],
            by_the_grant=True,
        )
    identity = await get_team_identity(request, db)
    return GrantRevoker(
        team_id=identity.team_id, agent_id=identity.agent_id, alias=identity.alias
    )


def _grant_id(value: str) -> str:
    try:
        return str(UUID(value))
    except ValueError:
        raise HTTPException(status_code=404, detail="grant not found") from None


@router.post("")
async def mint_identity_grant(
    request: Request,
    payload: GrantMintRequest,
    db=Depends(get_db),
    _scheme_guard: None = Depends(reject_grant_scheme),
    identity: TeamIdentity = Depends(get_live_team_identity),
) -> GrantView:
    # Revoking the issuing certificate ends the grant, so a grant needs one.
    issuing_certificate_id = (identity.certificate_id or "").strip()
    if not issuing_certificate_id:
        raise HTTPException(
            status_code=403, detail="grants can only be minted with a team certificate"
        )
    manager = db.get_manager("aweb")
    subject = await manager.fetch_one(
        f"""
        SELECT a.agent_id, a.alias, a.did_aw
        FROM {{{{tables.agents}}}} a
        WHERE a.agent_id = $1 AND a.team_id = $2 AND {current_member_sql("a")}
        """,
        identity.agent_id,
        identity.team_id,
    )
    if not subject:
        raise HTTPException(status_code=403, detail="subject identity is not active")
    subject_did_aw = (identity.did_aw or "").strip() or None

    now = datetime.now(timezone.utc)
    expires_at = (
        add_years(now, 100)
        if payload.ttl_seconds in (None, "never")
        else now + timedelta(seconds=payload.ttl_seconds)
    )
    async with manager.transaction() as tx:
        await tx.fetch_value(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            f"identity-grant:{payload.grant_did_key}",
        )
        existing = await tx.fetch_one(
            """
            SELECT grant_id, issued_at, expires_at
            FROM {{tables.identity_session_grants}}
            WHERE grant_did_key = $1 AND revoked_at IS NULL
            """,
            payload.grant_did_key,
        )
        if existing and (
            never_expires(existing.get("issued_at"), existing["expires_at"])
            or existing["expires_at"] > now
        ):
            raise HTTPException(
                status_code=409,
                detail="an active grant already exists for this grant_did_key",
            )
        if existing:
            # The active-key unique index covers all unrevoked rows, so an
            # expired-but-unrevoked grant must be retired before reissue.
            await tx.execute(
                "UPDATE {{tables.identity_session_grants}} SET revoked_at = $2 WHERE grant_id = $1",
                existing["grant_id"],
                now,
            )
        row = await tx.fetch_one(
            """
            INSERT INTO {{tables.identity_session_grants}} (
                team_id, subject_agent_id, subject_did_aw, grant_did_key,
                scopes, label, issued_by_certificate_id, issued_at, expires_at
            )
            VALUES ($1, $2::UUID, $3, $4, $5, $6, $7, $8, $9)
            RETURNING grant_id, issued_at, expires_at
            """,
            identity.team_id,
            identity.agent_id,
            subject_did_aw,
            payload.grant_did_key,
            payload.scopes,
            (payload.label or "").strip() or None,
            issuing_certificate_id,
            now,
            expires_at,
        )
        # Decided on live evidence still within its bound after every wait in
        # this transaction; a refusal rolls back the retirement and the row.
        identity.live_authority.require_current()
    return GrantView(
        grant_id=str(row["grant_id"]),
        team_id=identity.team_id,
        subject_alias=identity.alias,
        subject_did_aw=subject_did_aw,
        grant_did_key=payload.grant_did_key,
        scopes=payload.scopes,
        issued_at=row["issued_at"].isoformat(),
        expires_at=expiry_label(row["issued_at"], row["expires_at"]),
    )


@router.get("")
async def list_identity_grants(
    db=Depends(get_db),
    _scheme_guard: None = Depends(reject_grant_scheme),
    identity: TeamIdentity = Depends(get_team_identity),
) -> dict[str, list[GrantListItem]]:
    rows = await db.get_manager("aweb").fetch_all(
        """
        SELECT grant_id, team_id, subject_did_aw, grant_did_key, scopes, label,
               issued_at, expires_at, revoked_at
        FROM {{tables.identity_session_grants}}
        WHERE team_id = $1 AND subject_agent_id = $2::UUID
        ORDER BY issued_at DESC, grant_id ASC
        """,
        identity.team_id,
        identity.agent_id,
    )
    now = datetime.now(timezone.utc)
    return {
        "grants": [
            GrantListItem(
                grant_id=str(row["grant_id"]),
                team_id=row["team_id"],
                subject_alias=identity.alias,
                subject_did_aw=row.get("subject_did_aw") or None,
                grant_did_key=row["grant_did_key"],
                scopes=list(row["scopes"] or []),
                label=row.get("label") or None,
                status=grant_status(row, now),
                issued_at=row["issued_at"].isoformat(),
                expires_at=expiry_label(row["issued_at"], row["expires_at"]),
                revoked_at=row["revoked_at"].isoformat() if row["revoked_at"] else None,
            )
            for row in rows
        ]
    }


def _grant_status_not_found() -> JSONResponse:
    return JSONResponse(
        status_code=404,
        content={"code": "grant_not_found", "contract": "identity-grant-status.v1"},
    )


@router.get("/{grant_id}/status", response_model=None)
async def identity_grant_status(
    grant_id: str,
    request: Request,
    db=Depends(get_db),
    _scheme_guard: None = Depends(reject_grant_scheme),
    identity: TeamIdentity = Depends(get_team_identity),
) -> GrantStatusView | JSONResponse:
    try:
        grant_id = str(UUID(grant_id))
    except ValueError:
        return _grant_status_not_found()
    row = await db.get_manager("aweb").fetch_one(
        """
        SELECT g.grant_id, g.team_id, g.subject_did_aw, g.grant_did_key, g.scopes, g.label,
               g.issued_at, g.expires_at, g.revoked_at, g.issued_by_certificate_id,
               a.status AS subject_status, a.deleted_at AS subject_deleted_at,
               a.certificate_id, """
        + member_key_columns_sql("a")
        + """
        FROM {{tables.identity_session_grants}} AS g
        JOIN {{tables.agents}} AS a ON a.agent_id = g.subject_agent_id
        WHERE g.grant_id = $1::UUID AND g.team_id = $2 AND g.subject_agent_id = $3::UUID
        """,
        grant_id,
        identity.team_id,
        identity.agent_id,
    )
    if not row:
        return _grant_status_not_found()
    now = datetime.now(timezone.utc)
    effective, detail = await effective_grant_status(request, row, now)
    return GrantStatusView(
        grant_id=str(row["grant_id"]),
        team_id=row["team_id"],
        subject_alias=identity.alias,
        subject_did_aw=row.get("subject_did_aw") or None,
        grant_did_key=row["grant_did_key"],
        scopes=list(row["scopes"] or []),
        label=row.get("label") or None,
        status=grant_status(row, now),
        effective_status=effective,
        status_detail=detail,
        issued_at=row["issued_at"].isoformat(),
        expires_at=expiry_label(row["issued_at"], row["expires_at"]),
        revoked_at=row["revoked_at"].isoformat() if row["revoked_at"] else None,
        last_checked_at=now.isoformat(),
    )


@router.post("/{grant_id}/revoke")
async def revoke_identity_grant(
    grant_id: str,
    db=Depends(get_db),
    redis=Depends(get_redis),
    revoker: GrantRevoker = Depends(grant_revoker),
) -> dict[str, str]:
    grant_id = _grant_id(grant_id)
    manager = db.get_manager("aweb")
    async with manager.transaction() as tx:
        row = await tx.fetch_one(
            """
            SELECT grant_id, revoked_at
            FROM {{tables.identity_session_grants}}
            WHERE grant_id = $1::UUID AND team_id = $2 AND subject_agent_id = $3::UUID
            FOR UPDATE
            """,
            grant_id,
            revoker.team_id,
            revoker.agent_id,
        )
        if not row:
            raise HTTPException(status_code=404, detail="grant not found")
        if row["revoked_at"] is not None:
            return {
                "grant_id": grant_id,
                "status": "revoked",
                "revoked_at": row["revoked_at"].isoformat(),
            }
        now = datetime.now(timezone.utc)
        await tx.execute(
            "UPDATE {{tables.identity_session_grants}} SET revoked_at = $2 WHERE grant_id = $1::UUID",
            grant_id,
            now,
        )
        await tx.execute(
            """
            INSERT INTO {{tables.audit_log}} (team_id, alias, event_type, resource, details)
            VALUES ($1, $2, 'identity_grant.revoke', $3, $4::jsonb)
            """,
            revoker.team_id,
            revoker.alias,
            grant_id,
            json.dumps(
                {
                    "grant_id": grant_id,
                    "subject_agent_id": revoker.agent_id,
                    "by": "grant" if revoker.by_the_grant else "subject",
                }
            ),
        )
    await note_presence(redis, team_id=revoker.team_id)
    return {"grant_id": grant_id, "status": "revoked", "revoked_at": now.isoformat()}
