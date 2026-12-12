"""Recipient opt-in and exact current namespace consent for domain delivery."""

from awid.external_authority import canonical_protocol_domain
from awid.external_registry import ContactDomainEvidence
from awid.federation_errors import FederationAuthorityError


async def add_contact_domain(
    db, *, owner: str, domain: str, evidence: ContactDomainEvidence
) -> None:
    epoch = evidence.snapshot.open_epoch
    await db.get_manager("aweb").execute(
        """
        INSERT INTO {{tables.contact_domains}} (
            owner_did, domain, registry_origin, namespace_id, consent_epoch,
            consent_controller, consent_epoch_registered_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (owner_did, domain) DO UPDATE SET
            registry_origin = EXCLUDED.registry_origin,
            namespace_id = EXCLUDED.namespace_id,
            consent_epoch = EXCLUDED.consent_epoch,
            consent_controller = EXCLUDED.consent_controller,
            consent_epoch_registered_at = EXCLUDED.consent_epoch_registered_at,
            created_at = clock_timestamp()
        """,
        owner,
        domain,
        evidence.origin,
        evidence.namespace_id,
        epoch.seq,
        epoch.did_key,
        epoch.registered_at,
    )


async def list_contact_domains(db, *, owner: str) -> list[str]:
    rows = await db.get_manager("aweb").fetch_all(
        "SELECT domain FROM {{tables.contact_domains}} WHERE owner_did = $1 ORDER BY domain",
        owner,
    )
    return [row["domain"] for row in rows]


async def remove_contact_domain(db, *, owner: str, domain: str) -> bool:
    return bool(
        await db.get_manager("aweb").fetch_one(
            "DELETE FROM {{tables.contact_domains}} WHERE owner_did = $1 AND domain = $2 RETURNING domain",
            owner,
            domain,
        )
    )


async def contact_domain_matches(
    db, *, owner: str, address: str | None, did_aw: str, did_key: str, authority
) -> bool:
    if not address or "/" not in address or not owner.startswith("did:aw:"):
        return False
    if not did_aw.startswith("did:aw:") or not did_key.startswith("did:key:"):
        return False
    raw_domain = address.split("/", 1)[0]
    try:
        domain = canonical_protocol_domain(raw_domain)
    except FederationAuthorityError:
        return False
    # An address synthesized by an adapter is only a candidate. Neither
    # the address label nor a successful signature proves its domain.
    if raw_domain != domain:
        return False
    row = await db.get_manager("aweb").fetch_one(
        """
        SELECT registry_origin, namespace_id, consent_epoch, consent_controller,
               consent_epoch_registered_at
        FROM {{tables.contact_domains}}
        WHERE owner_did = $1 AND domain = $2
        FOR SHARE
        """,
        owner,
        domain,
    )
    if row is None:
        return False
    evidence = await authority.read_contact_domain(
        domain, sender=(address, did_aw, did_key)
    )
    if (
        evidence is None
        or evidence.origin != row["registry_origin"]
        or evidence.namespace_id != row["namespace_id"]
    ):
        return False
    epochs = evidence.snapshot.epochs
    index = row["consent_epoch"] - 1
    return (
        0 <= index < len(epochs)
        and epochs[index].did_key == row["consent_controller"]
        and epochs[index].registered_at == row["consent_epoch_registered_at"]
        and all(epoch.continuity == "rotated" for epoch in epochs[index + 1 :])
    )
