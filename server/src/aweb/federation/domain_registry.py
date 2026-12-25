"""The registry that a domain names, read as the server's own one is: through the
registry client and its bounded cache, at an address the strict resolver admits."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from awid.external_authority import RegistryAuthority
from awid.external_registry import namespace_controlled_by
from awid.federation_errors import FederationAuthorityError
from awid.log import canonical_server_origin
from awid.registry import CachedRegistryClient, RegistryClient

from .transport import PinnedTransport, admitted_addresses

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DomainRegistry:
    client: RegistryClient
    # The domain's own record names it, so an address it does not have does not
    # exist. Another registry's silence says nothing of the domain.
    named: bool


async def pinned_transport(activation, authority: RegistryAuthority) -> PinnedTransport:
    """Reuse strict resolver address admission, including its isolated-test policy."""
    try:
        approved_ips = await admitted_addresses(
            authority.registry_origin,
            host_resolver=activation.resolver.host_resolver,
            origin_context=activation.resolver.origin_context,
        )
    except TimeoutError as exc:
        logger.warning("Federation registry host lookup timed out", exc_info=True)
        raise FederationAuthorityError("sender_registry_unavailable") from exc
    return PinnedTransport(
        authority.registry_origin, approved_ips, activation.resolver.ssl_context
    )


class _PageRegistry(CachedRegistryClient):
    """Closed with the read it serves, so it leaves no refresh behind."""

    def _schedule_refresh(self, **_) -> bool:
        return False


@asynccontextmanager
async def domain_registry(
    activation, domain: str, home: CachedRegistryClient
) -> AsyncIterator[DomainRegistry]:
    """The registry that answers for ``domain``, by its DNS, asked once.

    ``home`` is the server's own registry client, given back when the domain
    names that registry. FederationAuthorityError when it cannot be said now
    which registry answers, or that registry holds the domain under another
    controller than the domain's record names.
    """
    authority = await activation._discover_registry_authority(domain)
    if authority.registry_origin == canonical_server_origin(home.registry_url):
        client, close = home, False
    else:
        client, close = (
            _PageRegistry(
                registry_url=authority.registry_origin,
                redis_client=home.redis_client,
                transport=await pinned_transport(activation, authority),
            ),
            True,
        )
    try:
        named = authority.selection == "dns"
        if named and not await _controlled(client, domain, authority):
            raise FederationAuthorityError("sender_address_did_mismatch")
        yield DomainRegistry(client, named)
    finally:
        if close:
            await client.aclose()


async def _controlled(client, domain: str, authority: RegistryAuthority) -> bool:
    """Whether the registry holds ``domain`` under the key its record names, or
    does not hold it. A cached answer that disagrees is asked again, once."""
    for read in (client.get_namespace, client.get_namespace_fresh):
        namespace = await read(domain)
        if namespace is None or namespace_controlled_by(
            authority, domain, namespace.controller_did, namespace.delegation
        ):
            return True
    return False
