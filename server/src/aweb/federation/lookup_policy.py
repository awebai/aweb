"""Caller roles for the one strict authority-resolution workflow."""

from dataclasses import dataclass, replace
from enum import Enum, StrEnum, auto

from awid.federation_errors import FederationErrorSpec, federation_error_spec

SENDER_IDENTITY_NOT_FOUND = federation_error_spec("sender_identity_not_found")
RECIPIENT_IDENTITY_NOT_FOUND = federation_error_spec("recipient_identity_not_found")
SENDER_ROUTE_MISSING = federation_error_spec("sender_route_missing")
RECIPIENT_ROUTE_MISSING = federation_error_spec("recipient_route_missing")
AUTHORITY_CAS_CONFLICT = federation_error_spec("federation_authority_cas_conflict")
RESOLVER_BUSY = federation_error_spec("federation_resolver_busy")


@dataclass(frozen=True)
class AuthorityLookupPolicy:
    missing_identity: FederationErrorSpec
    missing_route: FederationErrorSpec
    busy: FederationErrorSpec
    # Whether an address with no delivery origin is refused. A recipient may be
    # resident here, which needs no route.
    route_required: bool = True


SENDER_LOOKUP = AuthorityLookupPolicy(
    missing_identity=SENDER_IDENTITY_NOT_FOUND,
    missing_route=SENDER_ROUTE_MISSING,
    busy=AUTHORITY_CAS_CONFLICT,
)
CONTACT_LOOKUP = AuthorityLookupPolicy(
    missing_identity=RECIPIENT_IDENTITY_NOT_FOUND,
    missing_route=RECIPIENT_ROUTE_MISSING,
    busy=RESOLVER_BUSY,
)
RECIPIENT_LOOKUP = replace(CONTACT_LOOKUP, route_required=False)


def reason_for_lookup(reason: str, lookup: AuthorityLookupPolicy) -> str:
    """Discovery and evidence results are shared by sender and contact
    lookups, so an absent identity or an absent delivery origin is reported
    as the party this lookup is for; every other reason is unchanged."""
    if reason in {
        SENDER_IDENTITY_NOT_FOUND.reason,
        RECIPIENT_IDENTITY_NOT_FOUND.reason,
    }:
        return lookup.missing_identity.reason
    if reason in {SENDER_ROUTE_MISSING.reason, RECIPIENT_ROUTE_MISSING.reason}:
        return lookup.missing_route.reason
    return reason


class AuthorityResultState(StrEnum):
    VERIFIED = "verified"
    FAILED = "failed"


class EvidenceCacheUse(Enum):
    NORMAL = auto()
    BYPASS = auto()
