"""Origin-verified app installation and management routes."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from pydantic import ValidationError as PydanticValidationError

from aweb.app_credentials import APP_GRANT_READ, PURPOSES, verify_app_credential
from aweb.app_manifests import ManifestFetcher
from aweb.app_registry import (
    APP_ID_RE,
    get_installation_on,
    get_installed_app,
    list_installed_apps,
    normalize_app_id,
    validate_team_id,
)
from aweb.audit import (
    AuditActor,
    OperatorAuditRoute,
    audit_success,
    set_verified_audit_actor,
)
from aweb.config import get_app_grant_max_age_seconds
from aweb.db import DatabaseInfra, get_db_infra
from aweb.install_authority import (
    InstallEvidence,
    read_install_evidence,
    require_install_admin,
    require_install_admission,
)
from aweb.installation_requests import (
    approve_installation_request_on,
    get_installation_request_on,
    queue_installation_verification_on,
    request_installation_on,
)
from aweb.installation_views import (
    installation_view_on,
    pinned_manifest_on,
    semantic_diff,
)
from aweb.installations import (
    _lock_installation_on,
    install_verified_manifest_on,
    uninstall_installation_on,
)
from aweb.internal_auth import parse_internal_auth_context, resolve_internal_actor
from aweb.service_errors import (
    RESOURCE_NOT_FOUND_DETAIL,
    ServiceError,
    IdentityBindingError,
)
from aweb.application_state import RegistryClientUnavailable
from aweb.team_auth_deps import (
    get_live_team_identity,
    get_team_identity,
    renew_live_authority,
)

router = APIRouter(prefix="/v1/apps", tags=["apps"], route_class=OperatorAuditRoute)
MAX_INSTALL_BODY_BYTES = 1 << 20


class AppInstallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app_id: str = Field(..., min_length=1, max_length=63)
    origin: str = Field(..., min_length=1, max_length=512)
    digest: str = Field(..., min_length=71, max_length=71)
    granted_scopes: list[str] = Field(default_factory=list)
    expected_generation: StrictInt | None = Field(None, ge=1, le=9223372036854775807)


class AppPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    origin: str = Field(..., min_length=1, max_length=512)


class MemberInstallationRequest(AppPreviewRequest):
    app_id: str = Field(..., min_length=1, max_length=63)
    digest: str = Field(..., min_length=71, max_length=71)
    requested_scopes: list[str] = Field(default_factory=list)


class InstallationApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    granted_scopes: list[str] = Field(default_factory=list)
    expected_generation: StrictInt | None = Field(None, ge=1, le=9223372036854775807)


class ExpectedGeneration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_generation: StrictInt = Field(..., ge=1, le=9223372036854775807)


class InstalledAppResponse(BaseModel):
    app_id: str
    origin: str
    app_version: str
    manifest_version: int
    digest: str
    granted_scopes: list[str]
    installation_id: str
    generation: int
    state: str
    origin_verified: bool
    origin_verification_error: str | None = None


class InstalledAppsResponse(BaseModel):
    team_id: str
    apps: list[InstalledAppResponse]


class AppGrantStatusResponse(BaseModel):
    team_id: str
    app_id: str
    state: str
    origin: str
    app_version: str
    manifest_version: int
    digest: str
    granted_scopes: list[str]
    # Present from the start and null until installations carry an identity,
    # a generation and origin provenance; consumers that bind them refuse null.
    installation_id: str | None
    generation: int | None
    origin_verified: bool | None
    installed_at: datetime
    as_of: str
    max_age_seconds: int


def _failure(exc: ServiceError) -> HTTPException:
    if isinstance(exc, (IdentityBindingError, RegistryClientUnavailable)):
        raise exc
    code = getattr(exc, "code", None)
    detail = {"code": code, "message": str(exc)} if code is not None else exc.detail
    return HTTPException(status_code=exc.status_code, detail=detail)


async def _caller(
    request: Request,
    infra: DatabaseInfra,
    requested: str | None,
    *,
    live: bool = False,
):
    internal = parse_internal_auth_context(request)
    if internal is not None:
        # A forwarded actor that names an agent must be an active member; one
        # that names no agent is a team-level principal.
        await resolve_internal_actor(infra.get_manager("aweb"), internal)
        team_id = internal["team_id"]
        set_verified_audit_actor(
            request,
            AuditActor(
                team_id=team_id,
                principal_type=internal["principal_type"],
                auth_mode="internal",
                user_id=internal["principal_id"],
            ),
        )
        identity = None
    else:
        if live:
            # Installation and approval create authority: their live lane.
            identity = await get_live_team_identity(request, infra)
        else:
            identity = await get_team_identity(request, infra)
        team_id = identity.team_id
    if requested is not None and validate_team_id(requested) != team_id:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)
    return team_id, identity


async def _renewed(request: Request, infra: DatabaseInfra, identity):
    """A member's live evidence, read again once the manifest fetch is done."""
    if identity is None:
        return None
    return await renew_live_authority(request, infra, identity)


def _require_current(identity) -> None:
    """The member's live evidence is within its bound after every wait in the
    writing transaction; a refusal rolls the installation back. Forwarded
    operator actors keep their own authentication."""
    if identity is not None:
        identity.live_authority.require_current()


def _require_evidence(evidence: InstallEvidence | None) -> None:
    """The same for what the host's policy rested on, where it has such."""
    if evidence is not None:
        evidence.require_current()


def _fetcher(request: Request) -> ManifestFetcher:
    configured = getattr(request.app.state, "manifest_fetcher", None)
    return configured if configured is not None else ManifestFetcher()


async def _payload(request: Request, model):
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_INSTALL_BODY_BYTES:
            raise HTTPException(
                status_code=413, detail="install request exceeds the size bound"
            )
    try:
        return model.model_validate_json(bytes(body))
    except PydanticValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc


@router.get("/installed", response_model=InstalledAppsResponse)
async def list_installed_apps_route(
    request: Request,
    team_id: str = Query(..., min_length=1),
    db_infra: DatabaseInfra = Depends(get_db_infra),
) -> InstalledAppsResponse:
    try:
        authorized, _ = await _caller(request, db_infra, team_id)
        apps = await list_installed_apps(
            db_infra.get_manager("aweb"), team_id=authorized
        )
        return InstalledAppsResponse(
            team_id=authorized, apps=[InstalledAppResponse(**vars(app)) for app in apps]
        )
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.get("/installations")
async def list_installations_route(
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
) -> dict[str, Any]:
    try:
        authorized, _ = await _caller(request, db_infra, team_id)
        db = db_infra.get_manager("aweb")
        names = await db.fetch_all(
            "SELECT app_id FROM {{tables.team_app_installs}} WHERE team_id = $1 ORDER BY app_id",
            authorized,
        )
        async with db.transaction() as tx:
            records = [
                await get_installation_on(tx, team_id=authorized, app_id=row["app_id"])
                for row in names
            ]
        return {
            "team_id": authorized,
            "installations": [record for record in records if record is not None],
        }
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.get("/{app_id}/installation")
async def get_installation_route(
    app_id: str,
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    try:
        authorized, _ = await _caller(request, db_infra, team_id)
        async with db_infra.get_manager("aweb").transaction() as tx:
            row = await installation_view_on(tx, team_id=authorized, app_id=app_id)
        if row is None:
            raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)
        return row
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/preview")
async def preview_installation_route(
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
) -> dict[str, Any]:
    payload = await _payload(request, AppPreviewRequest)
    try:
        authorized, _ = await _caller(request, db_infra, team_id)
        fetched = await _fetcher(request).fetch(payload.origin)
        async with db_infra.get_manager("aweb").transaction() as tx:
            current = await get_installation_on(
                tx, team_id=authorized, app_id=fetched.manifest.app_id
            )
            previous = await pinned_manifest_on(
                tx, team_id=authorized, app_id=fetched.manifest.app_id
            )
        return {
            "app_id": fetched.manifest.app_id,
            "origin": fetched.origin,
            "digest": fetched.digest,
            "origin_verified": True,
            "manifest": fetched.manifest.document,
            "resolved": fetched.manifest.view(),
            "current": current,
            "diff": semantic_diff(previous, fetched.manifest),
        }
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/requests", status_code=201)
async def request_installation_route(
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    payload = await _payload(request, MemberInstallationRequest)
    try:
        authorized, _ = await _caller(request, db_infra, team_id)
        app_id = normalize_app_id(payload.app_id)
        fetched = await _fetcher(request).fetch(
            payload.origin, expected_digest=payload.digest
        )
        if fetched.manifest.app_id != app_id:
            raise HTTPException(422, detail={"code": "manifest_app_mismatch"})
        async with db_infra.get_manager("aweb").transaction() as tx:
            return await request_installation_on(
                tx,
                team_id=authorized,
                fetched=fetched,
                requested_scopes=payload.requested_scopes,
                actor=request.state.operator_audit_actor,
            )
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.get("/requests")
async def list_installation_requests_route(
    request: Request,
    mine: bool = Query(True),
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    try:
        authorized, identity = await _caller(request, db_infra, team_id)
        db = db_infra.get_manager("aweb")
        evidence = None
        if not mine:
            evidence = await read_install_evidence(
                db, request, identity, authorized, action="apps.requests.read"
            )
        async with db.transaction() as tx:
            if not mine:
                await require_install_admin(
                    tx,
                    request,
                    identity,
                    authorized,
                    action="apps.requests.read",
                    app_id="*",
                    evidence=evidence,
                )
            rows = await tx.fetch_all(
                """SELECT request_id,app_id,origin,digest,requested_scopes,requested_by,state,
                          installation_id,generation,created_at,resolved_at
                   FROM {{tables.app_installation_requests}} WHERE team_id=$1
                   AND (NOT $2 OR requested_by=$3::JSONB) ORDER BY created_at DESC""",
                authorized,
                mine,
                json.dumps(asdict(request.state.operator_audit_actor)),
            )
        records = [dict(row) for row in rows]
        for record in records:
            if isinstance(record["requested_by"], str):
                record["requested_by"] = json.loads(record["requested_by"])
        return {"team_id": authorized, "requests": records}
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/requests/{request_id}/approve", response_model=InstalledAppResponse)
async def approve_installation_request_route(
    request_id: UUID,
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    payload = await _payload(request, InstallationApproval)
    try:
        authorized, identity = await _caller(request, db_infra, team_id, live=True)
        db = db_infra.get_manager("aweb")
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.requests.approve"
        )
        async with db.transaction() as tx:
            pending = await get_installation_request_on(
                tx, team_id=authorized, request_id=request_id
            )
            request.state.operator_audit_target = "app:" + pending["app_id"]
            await require_install_admission(
                tx,
                request,
                identity,
                authorized,
                action="apps.requests.approve",
                app_id=pending["app_id"],
                unverified_origin=pending["origin"],
                evidence=evidence,
            )
            if pending["state"] != "pending":
                raise HTTPException(
                    409, detail={"code": "installation_request_resolved"}
                )
        fetched = await _fetcher(request).fetch(
            pending["origin"], expected_digest=pending["digest"]
        )
        identity = await _renewed(request, db_infra, identity)
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.requests.approve"
        )
        async with db.transaction() as tx:
            await _lock_installation_on(
                tx, team_id=authorized, app_id=pending["app_id"]
            )
            await require_install_admin(
                tx,
                request,
                identity,
                authorized,
                action="apps.requests.approve",
                app_id=pending["app_id"],
                verified_origin=fetched.origin,
                evidence=evidence,
            )
            row = await approve_installation_request_on(
                tx,
                team_id=authorized,
                request_id=request_id,
                fetched=fetched,
                granted_scopes=payload.granted_scopes,
                expected_generation=payload.expected_generation,
                installed_by_agent_id=identity.agent_id if identity else None,
            )
            await audit_success(tx, request, authorized)
            _require_current(identity)
            _require_evidence(evidence)
        return row
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/requests/{request_id}/decline")
async def decline_installation_request_route(
    request_id: UUID,
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    try:
        authorized, identity = await _caller(request, db_infra, team_id, live=True)
        db = db_infra.get_manager("aweb")
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.requests.decline"
        )
        async with db.transaction() as tx:
            row = await get_installation_request_on(
                tx, team_id=authorized, request_id=request_id, for_update=True
            )
            request.state.operator_audit_target = "app:" + row["app_id"]
            await require_install_admin(
                tx,
                request,
                identity,
                authorized,
                action="apps.requests.decline",
                app_id=row["app_id"],
                evidence=evidence,
            )
            if row["state"] != "pending":
                raise HTTPException(
                    409, detail={"code": "installation_request_resolved"}
                )
            await tx.execute(
                "UPDATE {{tables.app_installation_requests}} SET state='declined',resolved_at=clock_timestamp() WHERE request_id=$1",
                request_id,
            )
            await audit_success(tx, request, authorized)
            _require_evidence(evidence)
        return {"request_id": request_id, "state": "declined"}
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/{app_id}/reverify", status_code=202)
async def reverify_installation_route(
    app_id: str,
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    payload = await _payload(request, ExpectedGeneration)
    try:
        authorized, identity = await _caller(request, db_infra, team_id, live=True)
        app_id = normalize_app_id(app_id)
        request.state.operator_audit_target = "app:" + app_id
        db = db_infra.get_manager("aweb")
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.reverify"
        )
        async with db.transaction() as tx:
            await require_install_admin(
                tx,
                request,
                identity,
                authorized,
                action="apps.reverify",
                app_id=app_id,
                evidence=evidence,
            )
            job = await queue_installation_verification_on(
                tx,
                team_id=authorized,
                app_id=app_id,
                expected_generation=payload.expected_generation,
            )
            await audit_success(tx, request, authorized)
            _require_evidence(evidence)
        return job
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/install", response_model=InstalledAppResponse)
async def install_app_route(
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    payload = await _payload(request, AppInstallRequest)
    supplied_id = payload.app_id.strip().lower()
    request.state.operator_audit_target = (
        f"app:{supplied_id}" if APP_ID_RE.fullmatch(supplied_id) else "app:invalid"
    )
    try:
        authorized, identity = await _caller(request, db_infra, team_id, live=True)
        app_id = normalize_app_id(payload.app_id)
        db = db_infra.get_manager("aweb")
        # Admission permits only network work. Final authority uses the verified
        # origin in the writing transaction, never the unverified request hint.
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.install"
        )
        async with db.transaction() as tx:
            await require_install_admission(
                tx,
                request,
                identity,
                authorized,
                action="apps.install",
                app_id=app_id,
                unverified_origin=payload.origin,
                evidence=evidence,
            )
        fetched = await _fetcher(request).fetch(
            payload.origin, expected_digest=payload.digest
        )
        if fetched.manifest.app_id != app_id:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "manifest_app_mismatch",
                    "message": "Manifest names another app",
                },
            )
        identity = await _renewed(request, db_infra, identity)
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.install"
        )
        async with db.transaction() as tx:
            await _lock_installation_on(tx, team_id=authorized, app_id=app_id)
            await require_install_admin(
                tx,
                request,
                identity,
                authorized,
                action="apps.install",
                app_id=app_id,
                verified_origin=fetched.origin,
                evidence=evidence,
            )
            row = await install_verified_manifest_on(
                tx,
                team_id=authorized,
                fetched=fetched,
                granted_scopes=payload.granted_scopes,
                expected_generation=payload.expected_generation,
                installed_by_agent_id=identity.agent_id
                if identity is not None
                else None,
            )
            await audit_success(tx, request, authorized)
            _require_current(identity)
            _require_evidence(evidence)
        return row
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.post("/{app_id}/uninstall", response_model=InstalledAppResponse)
async def uninstall_installation_route(
    app_id: str,
    request: Request,
    team_id: str | None = Query(None),
    db_infra: DatabaseInfra = Depends(get_db_infra),
):
    payload = await _payload(request, ExpectedGeneration)
    try:
        authorized, identity = await _caller(request, db_infra, team_id, live=True)
        app_id = normalize_app_id(app_id)
        request.state.operator_audit_target = "app:" + app_id
        db = db_infra.get_manager("aweb")
        evidence = await read_install_evidence(
            db, request, identity, authorized, action="apps.uninstall"
        )
        async with db.transaction() as tx:
            await require_install_admin(
                tx,
                request,
                identity,
                authorized,
                action="apps.uninstall",
                app_id=app_id,
                evidence=evidence,
            )
            row = await uninstall_installation_on(
                tx,
                team_id=authorized,
                app_id=app_id,
                expected_generation=payload.expected_generation,
            )
            await audit_success(tx, request, authorized)
            _require_evidence(evidence)
        return row
    except ServiceError as exc:
        raise _failure(exc) from exc


@router.get("/self/grant", response_model=AppGrantStatusResponse)
async def app_grant_status_route(
    request: Request,
    db_infra: DatabaseInfra = Depends(get_db_infra),
) -> AppGrantStatusResponse:
    """The calling app's grant in the calling team; both come from the credential."""
    db = db_infra.get_manager("aweb")
    try:
        credential = await verify_app_credential(request, db, APP_GRANT_READ)
        app = await get_installed_app(
            db,
            team_id=credential.team_id,
            app_id=credential.app_id,
            digest=credential.digest,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    if app is None:
        # The installation moved to another digest, or went away, after the key
        # was checked: the key no longer belongs to an installed digest.
        raise HTTPException(
            status_code=403, detail=PURPOSES[APP_GRANT_READ].key_not_registered
        )

    return AppGrantStatusResponse(
        team_id=credential.team_id,
        app_id=app.app_id,
        state=app.state,
        origin=app.origin,
        app_version=app.app_version,
        manifest_version=app.manifest_version,
        digest=app.digest,
        granted_scopes=app.granted_scopes,
        installation_id=app.installation_id,
        generation=app.generation,
        origin_verified=app.origin_verified,
        installed_at=app.installed_at,
        as_of=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        max_age_seconds=get_app_grant_max_age_seconds(),
    )
