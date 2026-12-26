"""DNS TXT record verification for awid namespace authority.

Namespace verification uses:
    _awid.<domain> TXT "awid=v1; controller=<did:key>; [registry=<origin>;]"

TXT records inherit from the nearest ancestor awid record, which keeps
parent-authorized subdomains resolvable without duplicating TXT records on
every child name.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
import os

from awid.external_authority import (
    OriginContext,
    RegistryLookupFailed,
    SystemTXTOutcomeResolver,
    discover_registry_authority,
)
from awid.federation_errors import FederationAuthorityError
from awid.log import canonical_server_origin

# The registry of a server that is configured with none, the same as the
# clients' own default.
DEFAULT_AWID_REGISTRY_URL = "https://api.awdid.org"

DomainVerifier = Callable[[str], Awaitable["DomainAuthority"]]


@dataclass(frozen=True)
class DomainAuthority:
    controller_did: str
    registry_url: str
    dns_name: str
    inherited: bool = False
    registry_explicit: bool = False


class DnsVerificationError(Exception):
    """Raised when DNS verification of a domain fails."""


class DnsLookupError(DnsVerificationError):
    """The resolver could not answer; this is not absent or invalid DNS proof."""


class DnsRecordAbsentError(DnsVerificationError):
    """Neither the domain nor an ancestor has an awid record."""


async def verify_domain(domain: str) -> DomainAuthority:
    """Verify a domain's awid TXT record, walking up ancestor domains."""
    authority = await _lookup_domain_authority(domain)
    if authority is None:
        qname = awid_txt_name(domain)
        raise DnsRecordAbsentError(f"No TXT records found for {qname}")
    return authority


async def discover_registry_override(domain: str) -> str | None:
    """The registry that the domain's record names, or None (aweb-naapp calls it)."""
    authority = await _lookup_domain_authority(domain)
    if authority is None or not authority.registry_explicit:
        return None
    return authority.registry_url


def awid_txt_name(domain: str) -> str:
    return f"_awid.{_canonicalize_domain(domain)}"


def awid_txt_value(controller_did: str, registry_url: str | None = None) -> str:
    parts = ["awid=v1", f"controller={controller_did}"]
    if registry_url is not None:
        parts.append(f"registry={canonical_server_origin(registry_url)}")
    return "; ".join(parts) + ";"


async def _lookup_domain_authority(domain: str) -> DomainAuthority | None:
    """The nearest applying record, read by the one parser of all of them."""
    try:
        authority = await discover_registry_authority(
            domain,
            SystemTXTOutcomeResolver(),
            origin_context=_origin_context(),
        )
    except RegistryLookupFailed as exc:
        raise DnsLookupError(f"DNS lookup failed for {awid_txt_name(domain)}") from exc
    except FederationAuthorityError as exc:
        raise DnsVerificationError(
            f"The awid TXT record that applies to {domain} is invalid"
        ) from exc
    if authority.controller_did is None:
        return None
    return DomainAuthority(
        controller_did=authority.controller_did,
        registry_url=authority.registry_origin,
        dns_name=authority.authority_name,
        inherited=authority.inherited,
        registry_explicit=authority.registry_explicit,
    )


def _origin_context() -> OriginContext:
    """In development a record may name an http registry at an isolated host.

    Only the controller is used of what is read here; whoever calls the
    registry checks its address under a context of its own.
    """
    app_env = os.getenv("APP_ENV") or os.getenv("ENVIRONMENT") or ""
    if app_env.strip().lower() not in {"dev", "development", "local"}:
        return OriginContext()
    return OriginContext("development", True, "http://localhost")


def _canonicalize_domain(domain: str) -> str:
    """Lowercase and strip trailing dot."""
    return domain.lower().rstrip(".")
