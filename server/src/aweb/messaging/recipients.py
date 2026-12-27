"""One address-to-identity resolver for plaintext and encrypted mail/chat."""

from __future__ import annotations

from dataclasses import replace
from collections.abc import Mapping

from aweb.application_state import RegistryClientUnavailable
from aweb.messaging.refusals import (
    DeliveryRefusal,
    RecipientAddressNotFound,
    RecipientRegistryUnavailable,
    before_a_message_is_stored,
    refuse_removed_members,
    registry_dependency_refusal,
)
from http import HTTPStatus
from awid.federation_errors import FederationAuthorityError
from aweb.federation.errors import LocalRecipientNotFoundError
from aweb.federation.lookup_policy import RECIPIENT_ROUTE_MISSING

from aweb.awid_error_handling import (
    AWID_DEPENDENCY_ERRORS,
)
from aweb.member_team_key import members_in_standing
from aweb.messaging.address_auth import (
    identity_recipient,
    local_recipient_for_address_binding,
    resolved_recipient_delivery_origin,
    resolved_recipient_controller_did,
    local_recipient_visible_to_auth,
    namespace_uses_home_registry,
    refuse_same_origin_nonresident,
    requires_registry_address_binding,
    verified_signed_payload_json,
)
from aweb.messaging.alias_targets import (
    AmbiguousLocalAddressError,
    members_by_namespace_alias,
    namespace_exists,
    one_identity,
)
from aweb.messaging.kinds import MessageKind
from aweb.messaging.recipient import Recipient
from aweb.messaging.recipient_bindings import (
    RecipientBindingUse,
    signed_recipient_matches,
)


async def _resident_at_address(db, *, domain: str, name: str) -> Mapping | None:
    """The member whose own row names this address, beside its ID.

    A member found only by its team's domain and its name is a candidate, no
    more: the registry says first who holds the address.
    """
    address = f"{domain}/{name}"
    rows = await members_by_namespace_alias(db, namespace=domain, alias=name)
    if not any(
        str(row.get("address") or "").strip().lower() == address.lower() for row in rows
    ):
        return None
    try:
        local = one_identity(rows, address=address)
    except AmbiguousLocalAddressError:
        return None
    return local if local and str(local.get("did_aw") or "").strip() else None


async def _member_named(
    db, registry, *, domain: str, name: str
) -> tuple[Mapping | None, list[Mapping], list[Mapping]]:
    """The current member of the domain's teams that this name means, the rows
    it was found in, and those of members whom their team has removed.

    Each row stands or falls in its own team, before the rows of one identity
    are joined: it is reached while one of the teams still has it. Two
    identities make the name ambiguous, and no further team is asked. Local
    members come first, since one of them among the two decides the refusal.
    """
    address = f"{domain}/{name}"
    current: list[Mapping] = []
    removed: list[Mapping] = []
    rows = await members_by_namespace_alias(db, namespace=domain, alias=name)
    for row in sorted(rows, key=lambda row: (bool(row["did_aw"]), row["team_id"])):
        with before_a_message_is_stored():
            standing = await members_in_standing(registry, str(row["team_id"]), [row])
        (current if standing else removed).append(row)
        if len({(row["did_aw"], row["did_key"]) for row in current}) > 1:
            break
    try:
        return one_identity(current, address=address), current, removed
    except AmbiguousLocalAddressError as exc:
        raise DeliveryRefusal(
            status_code=HTTPStatus.CONFLICT,
            detail=f"{exc}. Use a team-qualified alias or ask the recipient to check their address.",
        ) from exc


def _signature_binds_recipient_address(
    signed, *, address: str, recipient: Mapping, kind: MessageKind
) -> bool:
    return bool(
        isinstance(signed, dict)
        and signed.get("type") == kind
        and signed_recipient_matches(
            signed,
            recipients=[recipient],
            allowed_to={address},
            use=RecipientBindingUse.ADDRESS_VISIBILITY,
        )
    )


async def resolve_address_recipient(
    db,
    auth,
    runtime,
    *,
    address: str,
    source: str,
    kind: MessageKind,
    signed_payload: str | None = None,
    signature: str | None = None,
) -> Recipient:
    """Resolve an address once to the one identity that receives the send."""
    return await _resolve_address_identity(
        db,
        auth,
        runtime,
        address=address,
        source=source,
        kind=kind,
        signed_payload=signed_payload,
        signature=signature,
    )


async def _resolve_address_identity(
    db,
    auth,
    runtime,
    *,
    address: str,
    source: str,
    kind: MessageKind,
    signed_payload: str | None = None,
    signature: str | None = None,
) -> Recipient:
    """Return the exact admitted identity and route for the sender's address.

    Implements Global And Local Identities (docs/identity-messaging-contract.md:126-146) and
    Strict Cross-Registry Sender Authority (docs/identity-messaging-contract.md:208-224).

    Local visibility, signed identity binding and strict authority discovery are
    shared by both message kinds. The returned participant is identity-scoped;
    its membership row does not become actor authority.
    """
    recipient: Recipient | None
    address = address.strip()
    if "/" not in address:
        raise DeliveryRefusal(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
            detail="Recipient address must be domain/name. Check the address and try again.",
        )
    domain, name = address.split("/", 1)
    registry = runtime.registry_client
    signed = verified_signed_payload_json(
        signed_payload=signed_payload, signature=signature, did_key=auth.did_key
    )
    local = await _resident_at_address(db, domain=domain, name=name)
    if local is not None:
        bound = _signature_binds_recipient_address(
            signed, address=address, recipient=local, kind=kind
        )
        needs_current = (
            requires_registry_address_binding(local)
            and signed is not None
            and bool(signed.get("to_did") or signed.get("to_stable_id"))
            and not bound
        )
        if bound or (
            local_recipient_visible_to_auth(local, auth) and not needs_current
        ):
            recipient = identity_recipient(local, address)
            return replace(recipient, requires_local_address_authority=True)

    authority = runtime.federation_authority
    try:
        home_namespace = await namespace_uses_home_registry(db, registry, domain)
    except DeliveryRefusal as exc:
        if exc.status_code != HTTPStatus.SERVICE_UNAVAILABLE:
            raise
        raise RecipientRegistryUnavailable(address=address) from exc
    resolution = None
    if registry is not None and (home_namespace or authority is None):
        try:
            resolution = await registry.resolve_address(
                domain, name, did_key=auth.did_key
            )
        except AWID_DEPENDENCY_ERRORS as exc:
            refusal = registry_dependency_refusal(
                exc, operation="AWID recipient address lookup"
            )
            if refusal.status_code == HTTPStatus.SERVICE_UNAVAILABLE:
                refusal = RecipientRegistryUnavailable(address=address)
            raise refusal from exc
    elif authority is not None:
        try:
            resolution = await authority.resolve_recipient(address, source_ip=source)
        except FederationAuthorityError as exc:
            if exc.http_status in (
                HTTPStatus.SERVICE_UNAVAILABLE,
                HTTPStatus.GATEWAY_TIMEOUT,
            ):
                raise RecipientRegistryUnavailable(address=address) from exc
            if exc.reason != "recipient_identity_not_found":
                raise

    if resolution is not None and resolution.did_aw:
        recipient = await local_recipient_for_address_binding(
            db,
            did_aw=resolution.did_aw,
            current_did_key=resolution.current_did_key,
            address=address,
        )
        if recipient is None:
            origin = resolved_recipient_delivery_origin(resolution)
            if not origin:
                if authority is not None:
                    await authority.forget_missing_route(address)
                raise FederationAuthorityError(
                    RECIPIENT_ROUTE_MISSING.reason, did_aw=resolution.did_aw
                )
            refuse_same_origin_nonresident(origin, origins=runtime.public_origins)
            recipient = Recipient.from_remote_projection(
                {
                    "agent_id": None,
                    "team_id": None,
                    "alias": name,
                    "address": address,
                    "did_aw": resolution.did_aw.strip(),
                    "did_key": (resolution.current_did_key or "").strip(),
                    "delivery_origin": origin,
                    "external": True,
                    "_authority_route_current": home_namespace or authority is not None,
                }
            )
        return replace(
            recipient,
            authority_controller_did=resolved_recipient_controller_did(resolution),
        )

    # Nobody holds the address, so a member found by its name may be meant.
    # A local projection supplies residence, not visibility or membership.
    # The caller still applies delivery policy and signed-recipient binding;
    # an absent registry grants no new key.
    # Somebody outside is told the same of a name that a team removed, of a
    # member they cannot see, and of one that nobody ever held.
    local, current, removed = await _member_named(
        db, registry, domain=domain, name=name
    )
    if local is None or (
        registry is not None
        and requires_registry_address_binding(local)
        and not (
            any(local_recipient_visible_to_auth(row, auth) for row in current)
            or _signature_binds_recipient_address(
                signed, address=address, recipient=local, kind=kind
            )
        )
    ):
        for row in removed:
            refuse_removed_members(
                names=[name],
                team_id=str(row["team_id"]),
                caller_team_id=auth.team_id,
            )
        if await namespace_exists(db, domain):
            raise LocalRecipientNotFoundError(address=address)
        if registry is None:
            raise RegistryClientUnavailable()
        raise RecipientAddressNotFound(address=address)
    recipient = identity_recipient(local, address)
    if not (recipient.get("did_aw") or recipient.get("did_key")):
        raise DeliveryRefusal(
            status_code=HTTPStatus.NOT_FOUND,
            detail="Recipient agent not found. Ask the recipient to reconnect and try again.",
        )
    return recipient
