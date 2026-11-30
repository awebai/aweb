"""Service registration for externally controlled AWID teams."""

from __future__ import annotations

import os
from importlib import metadata
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pgdbm import AsyncDatabaseManager
from pydantic import BaseModel, Field

from awid.dns_auth import enforce_timestamp_skew
from awid.log import canonical_server_origin
from awid.signing import canonical_json_bytes, verify_did_key_signature
from awid.team_ids import parse_team_id
from aweb.config import get_settings
from aweb.deps import get_db
from aweb.team_admission import admit_team
from aweb.team_registry import resolve_team_key

router = APIRouter(prefix="/v1", tags=["service-registration"])


class TeamServiceRegisterRequest(BaseModel):
    awid_team_id: str = Field(..., min_length=1)
    service_url: str = Field(..., min_length=1)
    dry_run: bool = False
    timestamp: str = Field(..., min_length=1)
    controller_signature: str = Field(..., min_length=1)


class TeamServiceRegisterNextStep(BaseModel):
    label: str
    command: str
    description: str = ""
    required: bool = False


class TeamServiceRegisterResponse(BaseModel):
    dry_run: bool
    status: str
    awid_team_id: str
    team_id: Optional[str] = None
    team_slug: Optional[str] = None
    owner_slug: Optional[str] = None
    team_did_key: str
    dashboard_url: Optional[str] = None
    next_steps: list[TeamServiceRegisterNextStep] = Field(default_factory=list)
    audit_id: Optional[str] = None


def _safe_package_version(package_name: str) -> str:
    try:
        return metadata.version(package_name)
    except Exception:
        return ""


def _public_service_url(request: Request) -> str:
    """The origin this service is reached at: AWEB_DISCOVERY_ORIGIN when set,
    else the app's public origin, which the standalone server reads from its
    settings and an embedding host passes when it mounts the app."""
    if discovery_origin := (os.getenv("AWEB_DISCOVERY_ORIGIN") or "").strip():
        return canonical_server_origin(discovery_origin).rstrip("/")
    return str(request.app.state.public_origin).rstrip("/")


def _team_service_register_signature_payload(body: TeamServiceRegisterRequest) -> bytes:
    return canonical_json_bytes(
        {
            "operation": "team_service_register",
            "awid_team_id": body.awid_team_id.strip(),
            "service_url": body.service_url.strip().rstrip("/"),
            "dry_run": bool(body.dry_run),
            "timestamp": body.timestamp.strip(),
        }
    )


def _team_service_register_next_steps(
    *,
    canonical_team_id: str,
    service_base: str,
) -> list[TeamServiceRegisterNextStep]:
    """The step a registered team's members take next: connect with aweb at
    the service's exact base, mount included."""
    return [
        TeamServiceRegisterNextStep(
            label="Connect each member's home",
            command=f"aweb workspace connect --service {service_base} --team {canonical_team_id}",
            description=(
                "Run with each member's identity home, which already holds this "
                "team's certificate."
            ),
            required=True,
        ),
    ]


def _service_base(request: Request, service_url: str) -> str:
    """The exact base this app's API answers at: the service origin plus the
    path the app is mounted at, /api under an embedding and empty at the
    standalone server's root."""
    return service_url + request.scope.get("root_path", "").rstrip("/")


@router.get("/discovery")
async def discovery(request: Request) -> dict[str, object]:
    """Public service discovery for CLI onboarding and team registration."""
    service_url = _public_service_url(request)
    # The settings are read only when no public registry is configured: an
    # embedding host's process has no database settings to load.
    registry_url = (
        os.getenv("AWID_PUBLIC_REGISTRY_URL") or get_settings().awid_registry_url
    ).strip()
    return {
        "onboarding_url": service_url,
        "aweb_url": service_url,
        "registry_url": registry_url,
        # Registration answers beside this route, under whatever path the
        # app is mounted at: /api/v1/... on an embedding's /api mount,
        # /v1/... at the standalone server's root.
        "team_registration_url": f"{_service_base(request, service_url)}/v1/teams/service-register",
        "version": _safe_package_version("aweb"),
        "features": ["teams", "service-register"],
    }


async def _ensure_service_registered_team(
    *,
    db: AsyncDatabaseManager,
    canonical_team_id: str,
    team_did_key: str,
    dry_run: bool,
) -> bool:
    parse_team_id(canonical_team_id)
    while True:
        existing = await db.fetch_one(
            """
            SELECT team_id, team_did_key
            FROM {{tables.teams}}
            WHERE team_id = $1
            """,
            canonical_team_id,
        )
        if existing is not None:
            stored_key = str(existing.get("team_did_key") or "").strip()
            if stored_key and stored_key != team_did_key:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "awid_team_controller_mismatch",
                        "message": "Existing service projection is bound to a different AWID team controller.",
                    },
                )
            return False

        if dry_run:
            return True
        if await admit_team(
            db=db, team_id=canonical_team_id, team_did_key=team_did_key
        ):
            return True
        # A concurrent admission won. Recheck its controller with the same
        # existing-team rule before returning the synced result.


@router.post("/teams/service-register", response_model=TeamServiceRegisterResponse)
async def register_team_with_service(
    body: TeamServiceRegisterRequest,
    request: Request,
    db=Depends(get_db),
) -> TeamServiceRegisterResponse:
    """Verify the controller request and admit or synchronize the native team."""
    canonical_team_id = body.awid_team_id.strip()
    try:
        domain, team_name = parse_team_id(canonical_team_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "validation_error",
                "message": "awid_team_id must be formatted as <team>:<domain>.",
            },
        ) from exc

    service_url = body.service_url.strip().rstrip("/")
    expected_service_url = _public_service_url(request)
    if service_url != expected_service_url:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "service_url_mismatch",
                "message": f"Signed service_url must match this service ({expected_service_url}).",
            },
        )

    try:
        enforce_timestamp_skew(body.timestamp)
    except HTTPException as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_controller_timestamp",
                "message": "Signed registration request expired. Regenerate it and try again.",
            },
        ) from exc

    def check_controller_signature(team_controller_did: str) -> None:
        try:
            verify_did_key_signature(
                did_key=team_controller_did,
                payload=_team_service_register_signature_payload(body),
                signature_b64=body.controller_signature,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_controller_signature",
                    "message": "Team controller signature did not verify.",
                },
            ) from exc

    aweb_db = db.get_manager("aweb")
    team_controller_did = await resolve_team_key(
        request, canonical_team_id, db=aweb_db, check_key=check_controller_signature
    )
    if not team_controller_did:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "awid_team_not_found",
                "message": "AWID team was not found.",
            },
        )

    team_created = await _ensure_service_registered_team(
        db=aweb_db,
        canonical_team_id=canonical_team_id,
        team_did_key=team_controller_did,
        dry_run=body.dry_run,
    )
    return TeamServiceRegisterResponse(
        dry_run=body.dry_run,
        status="dry-run" if body.dry_run else ("created" if team_created else "synced"),
        awid_team_id=canonical_team_id,
        team_id=canonical_team_id if not body.dry_run else None,
        team_slug=team_name,
        owner_slug=None,
        team_did_key=team_controller_did,
        dashboard_url=None,
        next_steps=_team_service_register_next_steps(
            canonical_team_id=canonical_team_id,
            service_base=_service_base(request, expected_service_url),
        ),
        audit_id=None,
    )
