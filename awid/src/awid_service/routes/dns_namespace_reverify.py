from __future__ import annotations

import logging

from fastapi import Depends, HTTPException

from awid.dns_verify import DnsVerificationError, DomainVerifier
from awid_service.deps import get_db, get_domain_verifier
from awid_service.namespace_epochs import is_exact

logger = logging.getLogger(__name__)

_RESERVED_LOCAL_DOMAINS = {"local"}


def is_reserved_local_domain(domain: str) -> bool:
    return domain in _RESERVED_LOCAL_DOMAINS


async def reverify_namespace_row(
    db,
    ns_row,
    *,
    domain: str,
    verify_domain: DomainVerifier,
    allow_local_bypass: bool,
    dns_failure_status: int,
    dns_failure_detail: str | None = None,
):
    """Record what DNS says of the namespace's controller; return the row.

    It never changes the controller or an epoch: only the key that DNS names,
    signing for itself, takes over (PUT). While exact DNS names another key the
    row says so, and the stored controller's writes are refused. An inherited
    answer names the ancestor's key, which says nothing against this one.
    """
    if is_reserved_local_domain(domain):
        if allow_local_bypass:
            return ns_row
        raise HTTPException(
            status_code=400, detail="local namespaces have no DNS to reverify"
        )

    try:
        dns_authority = await verify_domain(domain)
    except DnsVerificationError as exc:
        raise HTTPException(
            status_code=dns_failure_status,
            detail=dns_failure_detail or str(exc),
        ) from exc

    named = dns_authority.controller_did if is_exact(dns_authority) else None
    row = await db.fetch_one(
        """
        UPDATE {{tables.dns_namespaces}}
        SET dns_controller_did = NULLIF($2, controller_did),
            verification_status = 'verified',
            last_verified_at = NOW()
        WHERE namespace_id = $1 AND deleted_at IS NULL
        RETURNING namespace_id, domain, controller_did, dns_controller_did,
                  verification_status, default_delivery_origin, last_verified_at,
                  created_at, parent_domain, parent_controller_key
        """,
        ns_row["namespace_id"],
        named,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Namespace not found")
    if row["dns_controller_did"] is not None:
        logger.warning(
            "DNS names another namespace controller: domain=%s controller_did=%s dns_controller_did=%s",
            domain,
            row["controller_did"],
            row["dns_controller_did"],
        )
    return row


async def recheck_disputed_controller(
    domain: str,
    db_infra=Depends(get_db),
    verify_domain: DomainVerifier = Depends(get_domain_verifier),
) -> None:
    """Before a controller's write, ask DNS again if it named another key.

    So a namespace whose DNS is put back works again by itself. A namespace that
    is not disputed costs no DNS read here, and an answer that cannot be had
    leaves the record as it was.
    """
    db = db_infra.get_manager("aweb")
    disputed = await db.fetch_one(
        """
        SELECT namespace_id FROM {{tables.dns_namespaces}}
        WHERE domain = $1 AND deleted_at IS NULL AND dns_controller_did IS NOT NULL
        """,
        domain.lower().rstrip("."),
    )
    if disputed is None:
        return
    try:
        await reverify_namespace_row(
            db,
            disputed,
            domain=domain.lower().rstrip("."),
            verify_domain=verify_domain,
            allow_local_bypass=True,
            dns_failure_status=503,
        )
    except HTTPException:
        logger.info("Disputed namespace controller not rechecked: domain=%s", domain)
