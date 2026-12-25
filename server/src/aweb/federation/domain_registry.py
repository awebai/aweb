"""The registry that a domain names, read through the registry client, its cache
and its limits for registries that are not the server's own."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from awid.external_authority import RegistryAuthority
from awid.external_registry import namespace_controlled_by
from awid.federation_errors import FederationAuthorityError
from awid.log import canonical_server_origin
from awid.registry import CachedRegistryClient, RegistryClient
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DomainRegistry:
    client: RegistryClient
    # None for the server's own registry.
    origin: str | None
    # The domain's own record names it, so an address it does not have does not
    # exist. Another registry's silence says nothing of the domain.
    named: bool


class LookupFailures:
    """Domains whose registry could not be asked a moment ago, so that a page
    listed again does not ask at once again."""

    _SECONDS = 30

    def __init__(self, redis) -> None:
        self._redis = redis

    @staticmethod
    def _key(domain: str) -> str:
        return f"aweb:outside_registry_failed:{domain}"

    async def recent(self, domain: str) -> bool:
        try:
            return bool(await self._redis.exists(self._key(domain)))
        except (RedisError, OSError):
            return False

    async def keep(self, domain: str) -> None:
        try:
            await self._redis.set(self._key(domain), "1", ex=self._SECONDS)
        except (RedisError, OSError):
            logger.debug("Look-up failure not kept", exc_info=True)


class PageRegistry(CachedRegistryClient):
    """Closed with the read it serves, so it leaves no refresh behind.

    It reads an address, a key and a namespace, never a list or a log. So an
    answer is small, and what the shared cache keeps of a stranger's is smaller.
    """

    named_registry_response_bytes = 64 * 1024
    _KEPT_BYTES = 8 * 1024

    async def _redis_set(self, key, value, *, ex) -> None:
        if len(value) <= self._KEPT_BYTES:
            await super()._redis_set(key, value, ex=ex)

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
        yield await _answering(home, None, domain, authority)
        return

    async def selected(_domain: str) -> str:
        return authority.registry_origin

    # To this client the domain's registry is one that DNS selected: its address
    # is checked, its answers are small, and it is shown none of our credentials.
    client = PageRegistry(
        registry_url=home.registry_url,
        redis_client=home.redis_client,
        domain_registry_resolver=selected,
        registry_origin_context=activation.resolver.origin_context,
        named_registry_reads=home.named_registry_reads,
    )
    try:
        yield await _answering(client, authority.registry_origin, domain, authority)
    finally:
        await client.aclose()


async def _answering(client, origin, domain: str, authority) -> DomainRegistry:
    named = authority.selection == "dns"
    if named and not await _controlled(client, domain, authority):
        raise FederationAuthorityError("sender_address_did_mismatch")
    return DomainRegistry(client, origin, named)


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
