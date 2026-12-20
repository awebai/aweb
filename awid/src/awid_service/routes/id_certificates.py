"""Identity-tree registry endpoints (docs/id-certificates.md §3, §4)."""

from __future__ import annotations

import os
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from awid.controller_request import verify_controller_json_request
from awid.dns_verify import (
    DnsLookupError,
    DnsVerificationError,
    DomainVerifier,
    DomainAuthority,
)
from awid.id_certificates import (
    IDCertificateError,
    decode_id_chain_header,
    verify_id_certificate,
)
from awid.did import validate_stable_id
from awid.ratelimit import SignerCharge, rate_limit_dep, write_with_signer_charge
from awid_service.deps import get_db, get_domain_verifier
from awid_service.id_chains import check_chain_structure
from awid_service.id_registration import register_certificate
from awid_service.id_revocation import revoke_identity
from awid_service.id_status import status_snapshot
from awid_service.id_tree_gate import IdentityTreeRefusal, strict_json_object
from awid_service.id_tree_clock import app_clock

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/id-certificates", tags=["id-certificates"])

ID_CHAIN_HEADER = "X-AWID-ID-Chain"
SIGNED_PAYLOAD_HEADER = "X-AWEB-Signed-Payload"
_REGISTER_FIELDS = frozenset({"certificate", "expected_head", "invitation_id"})
_REVOKE_FIELDS = frozenset({"domain", "id", "expected_head", "effective_from"})
_STATUS_FIELDS = frozenset({"v", "domain", "ids"})
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MAX_STATUS_IDS = 8
_CERTIFICATE_ID = re.compile(r"sha256:[0-9a-f]{64}")
_WIRE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")


def _refusal(code: str, status: int) -> HTTPException:
    return HTTPException(
        status_code=status, detail={"code": code, "message": code.replace("_", " ")}
    )


def _expected_head(value: Any) -> str | None:
    if value is not None and (
        type(value) is not str or not _CERTIFICATE_ID.fullmatch(value)
    ):
        raise IDCertificateError("invalid_shape")
    return value


def _register_body(raw: bytes) -> tuple[dict, str | None, str | None]:
    body = strict_json_object(raw)
    if set(body) != _REGISTER_FIELDS:
        raise IDCertificateError("invalid_shape")
    expected_head = _expected_head(body["expected_head"])
    invitation_id = body["invitation_id"]
    if invitation_id is not None:
        try:
            canonical = (
                type(invitation_id) is str
                and str(uuid.UUID(invitation_id)) == invitation_id
            )
        except ValueError:
            canonical = False
        if not canonical:
            raise IDCertificateError("invalid_shape")
    signed = body["certificate"]
    if type(signed) is not dict or type(signed.get("certificate")) is not dict:
        raise IDCertificateError("invalid_shape")
    verify_id_certificate(signed, issuer_key=signed["certificate"].get("issuer_key"))
    if not signed["certificate"]["id"].startswith("did:aw:"):
        # A local agent's did:key certificate is carried by its holder, never
        # registered; enrollment acquires a did:aw instead.
        raise IDCertificateError("invalid_shape")
    return signed, expected_head, invitation_id


def _revoke_body(raw: bytes) -> tuple[str, str, str | None, datetime | None]:
    body = strict_json_object(raw)
    if set(body) != _REVOKE_FIELDS:
        raise IDCertificateError("invalid_shape")
    domain, id_ = body["domain"], body["id"]
    if (
        type(domain) is not str
        or not domain
        or type(id_) is not str
        or not id_.startswith("did:aw:")
    ):
        raise IDCertificateError("invalid_shape")
    effective_from = body["effective_from"]
    if effective_from is not None:
        if type(effective_from) is not str or not _WIRE_TIME.fullmatch(effective_from):
            raise IDCertificateError("invalid_shape")
        try:
            effective_from = datetime.strptime(
                effective_from, "%Y-%m-%dT%H:%M:%S.%fZ"
            ).replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise IDCertificateError("invalid_shape") from exc
    return domain, id_, _expected_head(body["expected_head"]), effective_from


def _status_body(raw: bytes) -> tuple[str, list[str]]:
    body = strict_json_object(raw)
    if set(body) != _STATUS_FIELDS or type(body["v"]) is not int or body["v"] != 1:
        raise IDCertificateError("invalid_shape")
    domain, ids = _canonical_domain(body["domain"]), body["ids"]
    if type(ids) is not list or len(ids) > _MAX_STATUS_IDS:
        raise IDCertificateError("invalid_shape")
    if len(set(map(str, ids))) != len(ids) or not all(
        _is_stable_id(id_) for id_ in ids
    ):
        raise IDCertificateError("invalid_shape")
    return domain, ids


def _canonical_domain(value) -> str:
    """The lowercase name without a trailing dot, as the namespace routes store it."""
    if type(value) is not str:
        raise IDCertificateError("invalid_shape")
    domain = value.lower().rstrip(".")
    if not 0 < len(domain) <= 253 or not all(
        _DOMAIN_LABEL.fullmatch(label) for label in domain.split(".")
    ):
        raise IDCertificateError("invalid_shape")
    return domain


def _is_stable_id(value) -> bool:
    if type(value) is not str or not value.startswith("did:aw:"):
        return False
    try:
        return validate_stable_id(value) == value
    except ValueError:
        return False


async def _dns_authority(
    verify_domain: DomainVerifier, domain: str
) -> DomainAuthority | None:
    """The existing exact-first ancestor discovery result, or no DNS anchor.

    Looked up before the transaction so no network call happens under its
    locks. The skip-DNS bypass proves nothing.
    """
    if os.environ.get("AWID_SKIP_DNS_VERIFY", "").strip() == "1":
        return None
    try:
        authority = await verify_domain(domain)
    except DnsLookupError as exc:
        logger.warning(
            "ID-tree DNS authority lookup unavailable for %s: %s",
            domain,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail={
                "code": "dns_unavailable",
                "message": "DNS lookup unavailable; retry later",
            },
            headers={"Retry-After": "1"},
        ) from exc
    except DnsVerificationError:
        return None
    return authority


async def _covering_signer(request: Request, *, domain: str, operation: str) -> str:
    if request.headers.get(SIGNED_PAYLOAD_HEADER) is None:
        raise HTTPException(
            status_code=401, detail="Covering AWID request envelope required"
        )
    return await verify_controller_json_request(
        request, payload_dict={"domain": domain, "operation": operation}
    )


@router.post(
    "/register",
    dependencies=[
        Depends(rate_limit_dep("id_certificate_register", allow_trusted_service=True))
    ],
)
async def register_id_certificate(
    request: Request,
    db_infra=Depends(get_db),
    verify_domain: DomainVerifier = Depends(get_domain_verifier),
) -> dict:
    """Register a parent-signed ID certificate as its subject's new head.

    The subject proves its current key with the covering request envelope;
    the parent's signature, checked against the parent's current key under
    the gate's locks, authorizes the issuance.
    """
    try:
        signed, expected_head, invitation_id = _register_body(await request.body())
    except IDCertificateError as exc:
        raise _refusal(exc.code, 400) from exc
    cert = signed["certificate"]

    signer = await _covering_signer(
        request, domain=cert["domain"], operation="register_id_certificate"
    )

    header = request.headers.get(ID_CHAIN_HEADER)
    if header is None:
        raise _refusal("invalid_shape", 400)
    try:
        chain = decode_id_chain_header(header)["certificates"]
    except IDCertificateError as exc:
        raise _refusal(exc.code, 400) from exc
    if chain[-1] != signed:
        raise _refusal("invalid_shape", 400)

    db = db_infra.get_manager("aweb")
    try:
        check_chain_structure(chain)
        dns_authority = await _dns_authority(verify_domain, cert["domain"])

        async def write(charge: SignerCharge) -> dict:
            return await register_certificate(
                db,
                chain=chain,
                expected_head=expected_head,
                invitation_id=invitation_id,
                signer=signer,
                dns_authority=dns_authority,
                clock=app_clock(request.app),
                count_issuer=charge,
            )

        return await write_with_signer_charge(request, write)
    except IdentityTreeRefusal as refused:
        raise _refusal(refused.code, refused.status) from refused


@router.post(
    "/revoke",
    dependencies=[
        Depends(rate_limit_dep("id_certificate_revoke", allow_trusted_service=True))
    ],
)
async def revoke_id_certificate(
    request: Request,
    db_infra=Depends(get_db),
    verify_domain: DomainVerifier = Depends(get_domain_verifier),
) -> dict:
    """Revoke a registered ID, proved by the ID itself, its valid parent or the namespace root."""
    try:
        domain, id_, expected_head, effective_from = _revoke_body(await request.body())
    except IDCertificateError as exc:
        raise _refusal(exc.code, 400) from exc
    signer = await _covering_signer(
        request, domain=domain, operation="revoke_id_certificate"
    )

    db = db_infra.get_manager("aweb")
    dns_authority = await _dns_authority(verify_domain, domain)

    async def write(charge: SignerCharge) -> dict:
        return await revoke_identity(
            db,
            domain=domain,
            subject_id=id_,
            expected_head=expected_head,
            effective_from=effective_from,
            signer=signer,
            dns_authority=dns_authority,
            clock=app_clock(request.app),
            count_revoker=charge,
        )

    try:
        return await write_with_signer_charge(request, write)
    except IdentityTreeRefusal as refused:
        raise _refusal(refused.code, refused.status) from refused


@router.post(
    "/status",
    dependencies=[
        Depends(rate_limit_dep("id_certificate_status", allow_trusted_service=True))
    ],
)
async def id_certificate_status(
    request: Request,
    db_infra=Depends(get_db),
    verify_domain: DomainVerifier = Depends(get_domain_verifier),
) -> dict:
    """A coherent snapshot of the domain's epochs and of exact requested registered IDs.

    Public requests are charged to their source IP's bucket; the configured
    service token exempts that budget.
    """
    try:
        domain, ids = _status_body(await request.body())
    except IDCertificateError as exc:
        raise _refusal(exc.code, 400) from exc
    dns_authority = await _dns_authority(verify_domain, domain)
    db = db_infra.get_manager("aweb")
    try:
        return await status_snapshot(
            db,
            domain=domain,
            ids=ids,
            dns_authority=dns_authority,
            clock=app_clock(request.app),
        )
    except IdentityTreeRefusal as refused:
        raise _refusal(refused.code, refused.status) from refused
