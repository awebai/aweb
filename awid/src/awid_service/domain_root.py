"""Reads that only a domain's current root may make (docs/awid-sot.md).

The complete lists of a domain's IDs, addresses and teams show what the public
lists leave out. Each takes a covering envelope signed by the domain's current
root, by the rule a root revocation follows: the open epoch, the stored
controller and DNS agree on the key.
"""

from __future__ import annotations

import logging
import os

from fastapi import HTTPException, Request

from awid.controller_request import verify_controller_json_request
from awid.dns_verify import (
    DnsLookupError,
    DnsVerificationError,
    DomainAuthority,
    DomainVerifier,
)
from awid.ratelimit import count_signer
from awid_service.id_tree_gate import current_root

logger = logging.getLogger(__name__)

SIGNED_PAYLOAD_HEADER = "X-AWEB-Signed-Payload"


def coded(code: str, status: int, message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=status,
        detail={"code": code, "message": message or code.replace("_", " ")},
    )


def dns_checks_skipped() -> bool:
    return os.environ.get("AWID_SKIP_DNS_VERIFY", "").strip() == "1"


def dns_unavailable(domain: str, cause: DnsLookupError) -> HTTPException:
    logger.warning(
        "DNS authority lookup unavailable for %s: %s", domain, type(cause).__name__
    )
    refusal = coded("dns_unavailable", 503, "DNS lookup unavailable; retry later")
    refusal.headers = {"Retry-After": "1"}
    return refusal


async def dns_authority(
    verify_domain: DomainVerifier, domain: str
) -> DomainAuthority | None:
    """The existing exact-first ancestor discovery result, or no DNS anchor.

    Looked up before the transaction so no network call happens under its
    locks. The skip-DNS bypass proves nothing.
    """
    if dns_checks_skipped():
        return None
    try:
        return await verify_domain(domain)
    except DnsLookupError as exc:
        raise dns_unavailable(domain, exc) from exc
    except DnsVerificationError:
        return None


async def covering_signer(request: Request, *, domain: str, operation: str) -> str:
    if request.headers.get(SIGNED_PAYLOAD_HEADER) is None:
        raise HTTPException(
            status_code=401, detail="Covering AWID request envelope required"
        )
    return await verify_controller_json_request(
        request, payload_dict={"domain": domain, "operation": operation}
    )


async def require_root_reader(
    request: Request,
    db,
    *,
    domain: str,
    operation: str,
    verify_domain: DomainVerifier,
) -> None:
    """Admit the request only when ``domain``'s current root signed it."""
    signer = await covering_signer(request, domain=domain, operation=operation)
    namespace = await db.fetch_one(
        """
        SELECT controller_did, parent_domain, parent_controller_key
        FROM {{tables.dns_namespaces}}
        WHERE domain = $1 AND deleted_at IS NULL
        """,
        domain,
    )
    if namespace is None:
        raise HTTPException(status_code=404, detail="Namespace not found")
    if signer != namespace["controller_did"]:
        raise coded("controller_required", 403)
    authority = await dns_authority(verify_domain, domain)
    if await current_root(db, domain, namespace, authority) is None:
        raise coded("evidence_unavailable", 503)
    await count_signer(request, f"namespace:{domain}")
