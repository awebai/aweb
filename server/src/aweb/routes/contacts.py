from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Security
from pydantic import BaseModel, ConfigDict, Field, field_validator

from awid.external_authority import canonical_protocol_domain
from awid.federation_errors import FederationAuthorityError
from awid.signing import canonical_json_bytes, verify_did_key_signature

from aweb.client_address import request_client_address
from aweb.messaging.contact_domains import (
    add_contact_domain,
    list_contact_domains,
    remove_contact_domain,
)
from aweb.messaging.address_auth import namespace_uses_home_registry
from aweb.messaging.handle_addresses import normalize_hosted_handle_reference
from aweb.messaging.replacement_announcements import (
    ReplacementAnnouncementRefused,
    check_replacement_announcement,
    store_replacement_announcement,
)
from aweb.application_state import application_registry_client
from aweb.messaging.contacts import (
    CONTACT_ADDRESS_PATTERN,
    add_contact,
    bind_contact_identity,
    list_contacts,
    normalize_owner_dids,
    remove_contact,
)
from aweb.deps import get_db
from aweb.identity_auth_deps import MessagingAuth, get_messaging_auth

router = APIRouter(prefix="/v1/contacts", tags=["aweb-contacts"])


def _owner_dids(identity: MessagingAuth) -> list[str]:
    return normalize_owner_dids(owner_dids=[identity.did_aw, identity.did_key])


class CreateContactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contact_address: str = Field(..., min_length=1, max_length=256)
    label: str = Field(default="")

    @field_validator("contact_address")
    @classmethod
    def _validate_contact_address(cls, v: str) -> str:
        v = normalize_hosted_handle_reference(v)
        if not v:
            raise ValueError("contact_address must not be empty")
        if not CONTACT_ADDRESS_PATTERN.match(v):
            raise ValueError("Invalid contact_address format")
        return v


class ContactView(BaseModel):
    contact_id: str
    contact_address: str | None
    label: str
    created_at: str
    reference_type: str = "identity"
    status: str = "active"
    handle_namespace: str | None = None
    target_agent_name: str | None = None
    contact_did_aw: str | None = None
    binding_controller_did: str | None = None
    binding_accepted_at: str | None = None


class ListContactsResponse(BaseModel):
    contacts: list[ContactView]


@router.post("", response_model=ContactView)
async def create_contact(
    request: Request,
    payload: CreateContactRequest,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.write"]),
) -> ContactView:
    owner_keys = _owner_dids(identity)
    owner_did = owner_keys[0] if owner_keys else ""
    authority = getattr(request.app.state, "federation_authority", None)
    if authority is None:
        raise FederationAuthorityError("federation_authority_coordination_unavailable")
    resolved = await authority.resolve_contact(
        payload.contact_address,
        source_ip=request_client_address(request),
    )
    result = await add_contact(
        db,
        owner_did=owner_did,
        contact_address=resolved.canonical_address,
        contact_did_aw=resolved.did_aw,
        binding_controller_did=resolved.controller_did,
        label=payload.label,
    )
    return ContactView(**result)


class BindContactIdentityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_old_did_aw: str | None = None
    address: str = Field(..., min_length=1, max_length=256)
    new_did_aw: str | None = None
    controller_did: str | None = None
    timestamp: str | None = None
    signature: str | None = None
    accept_reassignment: bool = False


@router.post("/{contact_id}/bind", response_model=ContactView)
async def bind_contact_identity_route(
    request: Request,
    contact_id: str,
    payload: BindContactIdentityRequest,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.write"]),
) -> ContactView:
    authority = getattr(request.app.state, "federation_authority", None)
    if authority is None:
        raise FederationAuthorityError("federation_authority_coordination_unavailable")
    resolved = await authority.resolve_contact(
        payload.address,
        source_ip=request_client_address(request),
    )
    replacement = bool(
        payload.expected_old_did_aw and payload.expected_old_did_aw != resolved.did_aw
    )
    if replacement:
        if (
            payload.new_did_aw != resolved.did_aw
            or payload.controller_did != resolved.controller_did
            or not payload.timestamp
            or not payload.signature
            or not payload.accept_reassignment
        ):
            raise FederationAuthorityError("contact_identity_binding_required")
        try:
            announcement_time = datetime.fromisoformat(
                payload.timestamp.replace("Z", "+00:00")
            )
            if announcement_time.tzinfo is None or announcement_time.microsecond != 0:
                raise ValueError("replacement timestamp shape")
            if (
                abs(
                    (
                        datetime.now(timezone.utc)
                        - announcement_time.astimezone(timezone.utc)
                    ).total_seconds()
                )
                > 300
            ):
                raise ValueError("replacement timestamp stale")
        except Exception as exc:
            raise FederationAuthorityError("contact_identity_binding_required") from exc
        announcement = canonical_json_bytes(
            {
                "address": resolved.canonical_address,
                "controller_did": payload.controller_did,
                "new_did": payload.new_did_aw,
                "old_did": payload.expected_old_did_aw,
                "timestamp": payload.timestamp,
            }
        )
        try:
            verify_did_key_signature(
                did_key=payload.controller_did,
                payload=announcement,
                signature_b64=payload.signature,
            )
        except Exception as exc:
            raise FederationAuthorityError("contact_identity_binding_required") from exc
    result = await bind_contact_identity(
        db,
        owner_dids=_owner_dids(identity),
        contact_id=contact_id,
        contact_address=resolved.canonical_address,
        expected_old_did_aw=payload.expected_old_did_aw,
        contact_did_aw=resolved.did_aw,
        controller_did=resolved.controller_did,
        replacement_accepted=replacement,
        request=request,
        owner_agent_id=identity.agent_id,
    )
    return ContactView(**result)


class ReplacementAnnouncement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str = Field(..., min_length=3, max_length=256)
    old_did: str = Field(..., min_length=1, max_length=256)
    new_did: str = Field(..., min_length=1, max_length=256)
    controller_did: str = Field(..., min_length=1, max_length=256)
    timestamp: str = Field(..., min_length=1, max_length=64)
    controller_signature: str = Field(..., min_length=1, max_length=256)


@router.post("/replacement-announcements", response_model=ReplacementAnnouncement)
async def publish_replacement_announcement(
    request: Request,
    payload: ReplacementAnnouncement,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.write"]),
) -> ReplacementAnnouncement:
    """The replacement key gives its service the controller's announcement.

    docs/trust-model.md, "Identity Key Loss". The service checks it against
    the address's current resolution, as recipient lookup reads it, and keeps
    it to return on this key's messages.
    """
    if "/" not in payload.address:
        raise HTTPException(422, "Use an address of the form domain/name.")
    domain, name = payload.address.split("/", 1)
    registry = application_registry_client(request.app.state)
    authority = getattr(request.app.state, "federation_authority", None)
    if authority is None or await namespace_uses_home_registry(db, registry, domain):
        resolved = await registry.resolve_address(domain, name)
        namespace = await registry.get_namespace(domain)
        if resolved is None or namespace is None:
            raise HTTPException(404, "The address is not registered.")
        current = (resolved.did_aw, resolved.current_did_key, namespace.controller_did)
    else:
        contact = await authority.resolve_contact(
            payload.address, source_ip=request_client_address(request)
        )
        current = (contact.did_aw, contact.current_did_key, contact.controller_did)
    announcement = payload.model_dump()
    try:
        check_replacement_announcement(
            announcement,
            caller_did_key=identity.did_key,
            current_did_aw=current[0],
            current_did_key=current[1],
            controller_did=current[2],
            now=datetime.now(timezone.utc),
        )
    except ReplacementAnnouncementRefused as exc:
        raise HTTPException(
            403,
            {
                "code": str(exc),
                "message": "This announcement does not name this key as the "
                "address's current replacement, signed by its controller.",
            },
        ) from exc
    await store_replacement_announcement(db, announcement)
    return payload


@router.get("", response_model=ListContactsResponse)
async def list_contacts_route(
    request: Request,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.read"]),
) -> ListContactsResponse:
    contacts = await list_contacts(db, owner_dids=_owner_dids(identity))
    return ListContactsResponse(contacts=[ContactView(**c) for c in contacts])


class ContactDomain(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=254)


class ContactDomainList(BaseModel):
    domains: list[str]


def _domain_for_contact(value: str) -> str:
    try:
        return canonical_protocol_domain(value)
    except FederationAuthorityError as exc:
        raise HTTPException(422, "Use an exact organization domain.") from exc


def _domain_contact_owner(identity: MessagingAuth) -> str:
    owner = (identity.did_aw or "").strip()
    if not owner.startswith("did:aw:"):
        raise HTTPException(403, "Domain contacts require a global recipient identity.")
    return owner


@router.post("/domains", response_model=ContactDomain)
async def create_contact_domain(
    request: Request,
    payload: ContactDomain,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.write"]),
) -> ContactDomain:
    owner = _domain_contact_owner(identity)
    domain = _domain_for_contact(payload.domain)
    authority = getattr(request.app.state, "federation_authority", None)
    evidence = (
        await authority.read_contact_domain(
            domain, source_ip=request_client_address(request)
        )
        if authority
        else None
    )
    if evidence is None:
        raise HTTPException(
            503, "The organization's verified authority is unavailable."
        )
    await add_contact_domain(db, owner=owner, domain=domain, evidence=evidence)
    return ContactDomain(domain=domain)


@router.get("/domains", response_model=ContactDomainList)
async def list_contact_domains_route(
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.read"]),
) -> ContactDomainList:
    rows = await list_contact_domains(db, owner=_domain_contact_owner(identity))
    return ContactDomainList(domains=rows)


@router.delete("/domains/{domain}")
async def delete_contact_domain(
    domain: str,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.write"]),
) -> dict:
    removed = await remove_contact_domain(
        db, owner=_domain_contact_owner(identity), domain=_domain_for_contact(domain)
    )
    if not removed:
        raise HTTPException(404, "Domain contact not found.")
    return {"deleted": True}


@router.delete("/{contact_id}")
async def delete_contact(
    request: Request,
    contact_id: str,
    db=Depends(get_db),
    identity: MessagingAuth = Security(get_messaging_auth, scopes=["contacts.write"]),
) -> dict:
    await remove_contact(db, owner_dids=_owner_dids(identity), contact_id=contact_id)
    return {"deleted": True}
