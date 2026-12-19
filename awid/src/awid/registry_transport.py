"""Address-checked, pinned transport for domain-selected registry origins."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager

import httpx

from awid.external_authority import (
    OriginContext,
    canonical_registry_origin,
    isolated_registry_test_enabled,
    validate_resolved_addresses,
)
from awid.external_registry import SystemHostResolver
from awid.federation_errors import FederationAuthorityError


# One client's reads at registries that domains name, at once: in all, and at
# any one of them, so that a slow one leaves room for the others.
MAX_NAMED_REGISTRY_READS = 32
MAX_READS_PER_NAMED_REGISTRY = 8


class NamedRegistryReads:
    """The reads in progress at registries other than the configured one."""

    def __init__(self) -> None:
        self._at: Counter[str] = Counter()

    @contextmanager
    def one(self, origin: str):
        """Count one read at ``origin``, or refuse it at once past a limit."""
        if (
            self._at.total() >= MAX_NAMED_REGISTRY_READS
            or self._at[origin] >= MAX_READS_PER_NAMED_REGISTRY
        ):
            raise httpx.PoolTimeout("too many reads of other registries")
        self._at[origin] += 1
        try:
            yield
        finally:
            self._at[origin] -= 1
            if not self._at[origin]:
                del self._at[origin]


class _ClosingStream(httpx.AsyncByteStream):
    def __init__(self, stream, transport):
        self.stream = stream
        self.transport = transport

    async def __aiter__(self):
        async for chunk in self.stream:
            yield chunk

    async def aclose(self):
        try:
            await self.stream.aclose()
        finally:
            await self.transport.aclose()


class RegistryOverrideTransport(httpx.AsyncBaseTransport):
    """Resolve once per request and check every answer before connecting.

    Explicit operator-configured registries and injected transports retain their
    existing policy. DNS-selected origins default to production address policy.
    Only an explicit isolated-development context admits isolated test origins.
    The request owner's timeout covers lookup, connection and response reading.
    """

    def __init__(self, *, origin_context: OriginContext | None = None):
        self.origin_context = origin_context or OriginContext()

    async def handle_async_request(self, request):
        try:
            origin = canonical_registry_origin(
                str(request.url.copy_with(path="/", query=None)),
                context=self.origin_context,
            )
            addresses = validate_resolved_addresses(
                await SystemHostResolver().resolve_all(request.url.host),
                allow_nonpublic_test=isolated_registry_test_enabled(
                    origin, self.origin_context
                ),
            )
        except FederationAuthorityError as exc:
            raise httpx.ConnectError(
                "registry destination refused or unavailable", request=request
            ) from exc
        origin_url = request.url
        request.headers["Host"] = origin_url.netloc.decode("ascii")
        request.extensions["sni_hostname"] = origin_url.host
        for position, address in enumerate(addresses):
            transport = httpx.AsyncHTTPTransport(trust_env=False)
            request.url = origin_url.copy_with(host=address)
            try:
                response = await transport.handle_async_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                await transport.aclose()
                if position == len(addresses) - 1:
                    raise
                continue
            except BaseException:
                await transport.aclose()
                raise
            response.stream = _ClosingStream(response.stream, transport)
            return response
        raise AssertionError("address validation requires a nonempty answer")
