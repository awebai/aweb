"""A namespace controller's authority over a write, decided inside that write."""

from __future__ import annotations

from fastapi import HTTPException

from awid.ratelimit import SignerCharge


async def lock_namespace(tx, domain: str):
    """The live namespace, held against rotation and retirement until ``tx`` ends.

    Take it before any team or address lock: retirement holds the namespace
    exclusively first.
    """
    return await tx.fetch_one(
        """
        SELECT namespace_id, controller_did, default_delivery_origin,
               parent_domain, parent_controller_key
        FROM {{tables.dns_namespaces}}
        WHERE domain = $1 AND deleted_at IS NULL
        FOR SHARE
        """,
        domain,
    )


async def authorize_namespace_write(
    tx, charge: SignerCharge, *, domain: str, caller_did: str, managing: str
):
    """Admit ``caller_did``'s write in ``tx`` and return the locked namespace.

    Only the controller current at the write passes: one that a rotation
    replaced while its request was in flight is refused.
    """
    namespace = await lock_namespace(tx, domain)
    if namespace is None:
        raise HTTPException(status_code=404, detail="Namespace not found")
    if caller_did != namespace["controller_did"]:
        raise HTTPException(
            status_code=403,
            detail=f"Only the namespace controller can manage {managing}",
        )
    await charge(f"namespace:{domain}")
    return namespace
