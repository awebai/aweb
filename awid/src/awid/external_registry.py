"""Verified-only external registry adapter for strict federation authority."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit

from awid.external_authority import (
    OriginContext,
    RegistryAuthority,
    TXTOutcomeResolver,
    authority_statement,
    canonical_protocol_address,
    canonical_protocol_domain,
    discover_registry_authority,
    isolated_registry_test_enabled,
    validate_resolved_addresses,
)
from awid.external_http import PinnedRegistryHTTP, escaped_path_component
from awid.federation_errors import FederationAuthorityError
from awid.log import canonical_server_origin
from awid.did import validate_did, validate_stable_id
from awid.id_certificates import (
    NamespaceEpochSnapshot,
    NamespaceEpochsError,
    decode_namespace_epoch_snapshot,
    namespace_authority_valid,
)
from awid.identity_log_verify import (
    IdentityCheckpoint,
    VerifiedIdentityLog,
    verify_identity_head,
    verify_identity_log,
)


class HostResolver(Protocol):
    async def resolve_all(self, hostname: str) -> tuple[str, ...]: ...


class RegistryHTTP(Protocol):
    async def get_json(
        self,
        path: str,
        *,
        bypass_cache: bool = False,
        not_found_reason: str = "sender_identity_not_found",
    ) -> Any: ...

    async def read_namespace_status(self, domain: str) -> Any: ...

    async def aclose(self) -> None: ...


# A lookup outlives the read that gave up on it. Lookups of names that others
# choose have threads of their own, so slow ones never take the event loop's.
_LOOKUPS = ThreadPoolExecutor(max_workers=32, thread_name_prefix="registry-lookup")


class SystemHostResolver:
    async def resolve_all(self, hostname: str) -> tuple[str, ...]:
        try:
            results = await asyncio.get_running_loop().run_in_executor(
                _LOOKUPS,
                socket.getaddrinfo,
                hostname,
                None,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
            )
        except OSError as exc:
            raise FederationAuthorityError("sender_registry_unavailable") from exc
        addresses: list[str] = []
        for _family, _type, _proto, _canonname, sockaddr in results:
            address = sockaddr[0]
            if address not in addresses:
                addresses.append(address)
        return tuple(addresses)


@dataclass(frozen=True)
class ContactDomainEvidence:
    origin: str
    namespace_id: str
    snapshot: NamespaceEpochSnapshot


@dataclass(frozen=True)
class ExternalAuthorityEvidence:
    canonical_address: str
    authority_selection: str
    authority_name: str
    controller_did: str
    authority_statement_version: str
    authority_statement_digest: str
    inherited: bool
    registry_explicit: bool
    registry_origin: str
    address_id: str | None
    did_aw: str
    current_did_key: str
    delivery_origin: str
    authority_generation: int
    approved_ips: tuple[str, ...]
    verified_log: VerifiedIdentityLog
    verified_checkpoint: IdentityCheckpoint | None = None

    def claim_evidence(self) -> dict[str, object]:
        return {
            "canonical_address": self.canonical_address,
            "did_aw": self.did_aw,
            "current_did_key": self.current_did_key,
            "delivery_origin": self.delivery_origin,
            "generation": self.authority_generation,
        }


# What is read of an ID's log at another registry, as it comes, and of any answer
# of one. The channel reads as much of a log (OTHERS_LOG_MAX_BYTES in channel-core's
# registry_reads.ts): the two move together, or a sender is accepted here whom the
# reader can never check. The registry's own reading of the logs that it holds has
# MAX_LOG_ENTRIES (identity_log_verify).
MAX_ANSWER_BYTES = 128 * 1024

HTTPFactory = Callable[[str, tuple[str, ...], int], RegistryHTTP]


def namespace_controlled_by(
    authority: RegistryAuthority,
    domain: str,
    controller_did: str | None,
    delegation: dict[str, Any] | None,
) -> bool:
    """Whether a registry holds ``domain`` under the key that its DNS record names.

    An inherited record also admits a child under its own key, which the parent
    delegated; one under the parent's key needs no delegation.
    """
    if controller_did == authority.controller_did:
        return True
    return bool(authority.inherited) and namespace_authority_valid(
        domain,
        {
            "domain": domain,
            "dns_name": authority.authority_name,
            "inherited": authority.inherited,
            "controller_key": authority.controller_did,
        },
        controller_did,
        delegation,
    )


class StrictExternalRegistry:
    def __init__(
        self,
        *,
        txt_resolver: TXTOutcomeResolver,
        host_resolver: HostResolver | None = None,
        http_factory: HTTPFactory | None = None,
        origin_context: OriginContext | None = None,
        ssl_context: ssl.SSLContext | None = None,
        deadline_seconds: float = 5.0,
    ) -> None:
        if not 0 < deadline_seconds <= 5.0:
            raise ValueError("resolver deadline must be at most five seconds")
        self.deadline_seconds = deadline_seconds
        self.txt_resolver = txt_resolver
        self.host_resolver = host_resolver or SystemHostResolver()
        self.origin_context = origin_context or OriginContext()
        self.ssl_context = ssl_context
        self.http_factory = http_factory or self._default_http_factory
        self._clients: dict[tuple[str, tuple[str, ...], int], RegistryHTTP] = {}

    def _default_http_factory(
        self, origin: str, approved_ips: tuple[str, ...], generation: int
    ) -> RegistryHTTP:
        return PinnedRegistryHTTP(
            origin=origin,
            approved_ips=approved_ips,
            authority_generation=generation,
            max_response_bytes=MAX_ANSWER_BYTES,
            ssl_context=self.ssl_context,
        )

    async def registry_addresses(self, origin: str) -> tuple[str, ...]:
        """The addresses to read the registry at ``origin`` from, once each.

        A stranger's record names any other registry, so all of its addresses
        must be public. The operator names the server's own, private or not.
        """
        answers = await self.host_resolver.resolve_all(urlsplit(origin).hostname or "")
        if answers and origin == self.origin_context.own_registry:
            return tuple(dict.fromkeys(answers))
        return validate_resolved_addresses(
            answers,
            allow_nonpublic_test=isolated_registry_test_enabled(
                origin, self.origin_context
            ),
        )

    async def _client(
        self, authority: RegistryAuthority, generation: int, *, reusable: bool = True
    ) -> tuple[RegistryHTTP, tuple[str, ...]]:
        hostname = urlsplit(authority.registry_origin).hostname
        if not hostname:
            raise FederationAuthorityError("sender_registry_origin_forbidden")
        approved = await self.registry_addresses(authority.registry_origin)
        if not reusable:
            return self.http_factory(
                authority.registry_origin, approved, generation
            ), approved
        key = (authority.registry_origin, approved, generation)
        client = self._clients.get(key)
        if client is None:
            client = self.http_factory(authority.registry_origin, approved, generation)
            self._clients[key] = client
        return client, approved

    async def fetch_evidence(
        self,
        address: str,
        *,
        authority_generation: int,
        checkpoint: IdentityCheckpoint | None = None,
        bypass_cache: bool = False,
        discovered_authority: RegistryAuthority | None = None,
        not_found_reason: str = "sender_identity_not_found",
        require_delivery: bool = True,
    ) -> ExternalAuthorityEvidence:
        """Verify evidence, classifying absent objects for the caller's lookup role.

        Without ``require_delivery`` an address with no delivery origin is
        evidence too, with an empty one; an origin that is there is always
        checked.
        """
        try:
            async with asyncio.timeout(self.deadline_seconds):
                return await self._fetch_evidence(
                    address,
                    authority_generation=authority_generation,
                    checkpoint=checkpoint,
                    bypass_cache=bypass_cache,
                    discovered_authority=discovered_authority,
                    not_found_reason=not_found_reason,
                    require_delivery=require_delivery,
                )
        except FederationAuthorityError:
            raise
        except TimeoutError as exc:
            raise FederationAuthorityError("sender_registry_unavailable") from exc

    async def fetch_contact_domain(
        self,
        domain: str,
        *,
        authority: RegistryAuthority,
        authority_generation: int,
        sender: tuple[str, str, str] | None = None,
        cohort_controller: str | None = None,
    ) -> ContactDomainEvidence | None:
        """Read exact namespace continuity and, for delivery, the concrete sender."""
        client = None
        try:
            async with asyncio.timeout(self.deadline_seconds):
                if authority.selection != "dns":
                    return None
                client, approved_ips = await self._client(
                    authority, authority_generation, reusable=False
                )
                namespace, controller = await self._verified_namespace(
                    client,
                    domain,
                    authority,
                    bypass_cache=True,
                    not_found_reason="sender_identity_not_found",
                )
                namespace_id = namespace.get("namespace_id")
                if (
                    not isinstance(namespace_id, str)
                    or not namespace_id
                    or namespace.get("verification_status") != "verified"
                    or (
                        cohort_controller is not None
                        and controller != cohort_controller
                    )
                ):
                    return None
                if sender is not None:
                    address, did_aw, did_key = sender
                    if canonical_protocol_address(address).split("/", 1)[0] != domain:
                        return None
                    current = await self._fetch_evidence(
                        address,
                        authority_generation=authority_generation,
                        checkpoint=None,
                        bypass_cache=True,
                        discovered_authority=authority,
                        not_found_reason="sender_identity_not_found",
                        require_delivery=False,
                        verified_namespace=(client, approved_ips, controller),
                    )
                    if (
                        current.canonical_address != address
                        or current.did_aw != did_aw
                        or current.current_did_key != did_key
                    ):
                        return None
                acquired_at = time.monotonic_ns()
                snapshot = decode_namespace_epoch_snapshot(
                    await client.read_namespace_status(domain),
                    domain,
                    acquired_monotonic_ns=acquired_at,
                )
                if (
                    snapshot.age_seconds() > 5
                    or snapshot.open_epoch.did_key != controller
                    or (
                        cohort_controller is None
                        and not namespace_authority_valid(
                            domain,
                            {
                                "domain": domain,
                                "dns_name": authority.authority_name,
                                "inherited": authority.inherited,
                                "controller_key": authority.controller_did,
                            },
                            snapshot.open_epoch.did_key,
                            snapshot.delegation,
                        )
                    )
                ):
                    return None
                return ContactDomainEvidence(
                    authority.registry_origin, namespace_id, snapshot
                )
        except (FederationAuthorityError, NamespaceEpochsError, TimeoutError):
            return None
        finally:
            if client is not None:
                await client.aclose()

    async def _fetch_evidence(
        self,
        address: str,
        *,
        authority_generation: int,
        checkpoint: IdentityCheckpoint | None,
        bypass_cache: bool,
        discovered_authority: RegistryAuthority | None,
        not_found_reason: str,
        require_delivery: bool = True,
        verified_namespace: tuple[RegistryHTTP, tuple[str, ...], str] | None = None,
    ) -> ExternalAuthorityEvidence:
        canonical_address = canonical_protocol_address(address)
        domain, name = canonical_address.split("/", 1)
        if authority_generation < 1:
            raise ValueError("authority_generation must be positive")
        authority = discovered_authority
        if authority is None:
            authority = await discover_registry_authority(
                domain,
                self.txt_resolver,
                origin_context=self.origin_context,
            )
        if verified_namespace is None:
            client, approved_ips = await self._client(authority, authority_generation)
            _, controller_did = await self._verified_namespace(
                client,
                domain,
                authority,
                bypass_cache=bypass_cache,
                not_found_reason=not_found_reason,
            )
        else:
            client, approved_ips, controller_did = verified_namespace
        statement = authority_statement(
            authority_name=authority.authority_name,
            controller_did=controller_did,
            inherited=authority.inherited,
            registry_explicit=authority.registry_explicit,
            registry_origin=authority.registry_origin,
            selection=authority.selection,
            version="awid-v1",
        )
        address_row = await self._object(
            client,
            (
                f"/v1/namespaces/{escaped_path_component(domain)}"
                f"/addresses/{escaped_path_component(name)}"
            ),
            bypass_cache=bypass_cache,
            not_found_reason=not_found_reason,
        )
        address_domain = address_row.get("domain")
        if not isinstance(address_domain, str) or address_row.get("name") != name:
            raise FederationAuthorityError("sender_address_did_mismatch")
        try:
            canonical_address_domain = canonical_protocol_domain(address_domain)
        except FederationAuthorityError as exc:
            raise FederationAuthorityError("sender_address_did_mismatch") from exc
        if canonical_address_domain != domain:
            raise FederationAuthorityError("sender_address_did_mismatch")
        did_aw = address_row.get("did_aw")
        current_did_key = address_row.get("current_did_key")
        if not isinstance(did_aw, str) or not isinstance(current_did_key, str):
            raise FederationAuthorityError("sender_address_did_mismatch")
        try:
            validate_stable_id(did_aw)
        except ValueError as exc:
            raise FederationAuthorityError("sender_registry_protocol_invalid") from exc
        delivery = address_row.get("delivery")
        delivery_origin = (
            delivery.get("origin")
            if isinstance(delivery, dict)
            else address_row.get("delivery_origin")
        )
        if delivery_origin is None or delivery_origin == "":
            if require_delivery:
                raise FederationAuthorityError("sender_route_missing", did_aw=did_aw)
            delivery_origin = ""
        elif not isinstance(delivery_origin, str):
            raise FederationAuthorityError("sender_registry_protocol_invalid")
        else:
            try:
                if canonical_server_origin(delivery_origin) != delivery_origin:
                    raise FederationAuthorityError("sender_registry_protocol_invalid")
            except ValueError as exc:
                raise FederationAuthorityError(
                    "sender_registry_protocol_invalid"
                ) from exc
        address_id = address_row.get("address_id")
        if address_id is not None and not isinstance(address_id, str):
            raise FederationAuthorityError("sender_registry_protocol_invalid")

        key_row = await self._object(
            client,
            f"/v1/did/{escaped_path_component(did_aw)}/key",
            bypass_cache=bypass_cache,
            not_found_reason=not_found_reason,
        )
        if key_row.get("did_aw") != did_aw:
            raise FederationAuthorityError("sender_address_did_mismatch", did_aw=did_aw)
        if key_row.get("current_did_key") != current_did_key:
            raise FederationAuthorityError("sender_current_key_mismatch", did_aw=did_aw)

        # A missing required log is unverifiable evidence in either lookup role.
        verified: VerifiedIdentityLog | None = None
        head = key_row.get("log_head")
        if key_row.get("status") != "OK_DEGRADED" and isinstance(head, dict):
            try:
                verified = verify_identity_head(
                    did_aw=did_aw,
                    current_did_key=current_did_key,
                    entry=head,
                    checkpoint=checkpoint,
                )
            except FederationAuthorityError as exc:
                if exc.reason != "sender_identity_unverifiable":
                    raise
        if verified is None:
            try:
                log = await client.get_json(
                    f"/v1/did/{escaped_path_component(did_aw)}/log",
                    bypass_cache=bypass_cache,
                )
            except FederationAuthorityError as exc:
                if exc.reason in {
                    "sender_identity_not_found",
                    "sender_registry_unavailable",
                }:
                    raise FederationAuthorityError(
                        "sender_identity_unverifiable", did_aw=did_aw
                    ) from exc
                raise
            if not isinstance(log, list):
                raise FederationAuthorityError("sender_registry_protocol_invalid")
            verified = await asyncio.to_thread(
                verify_identity_log,
                did_aw=did_aw,
                entries=log,
                expected_current_did_key=current_did_key,
                checkpoint=checkpoint,
            )

        return ExternalAuthorityEvidence(
            canonical_address=canonical_address,
            authority_selection=authority.selection,
            authority_name=authority.authority_name,
            controller_did=controller_did,
            authority_statement_version=statement.version,
            authority_statement_digest=statement.digest,
            inherited=authority.inherited,
            registry_explicit=authority.registry_explicit,
            registry_origin=authority.registry_origin,
            address_id=address_id,
            did_aw=did_aw,
            current_did_key=current_did_key,
            delivery_origin=delivery_origin,
            authority_generation=authority_generation,
            approved_ips=approved_ips,
            verified_log=verified,
            verified_checkpoint=checkpoint,
        )

    async def _verified_namespace(
        self,
        client: RegistryHTTP,
        domain: str,
        authority: RegistryAuthority,
        *,
        bypass_cache: bool,
        not_found_reason: str,
    ) -> tuple[dict[str, Any], str]:
        namespace = await self._object(
            client,
            f"/v1/namespaces/{escaped_path_component(domain)}",
            bypass_cache=bypass_cache,
            not_found_reason=not_found_reason,
        )
        namespace_domain = namespace.get("domain")
        namespace_controller = namespace.get("controller_did")
        if not isinstance(namespace_domain, str) or not isinstance(
            namespace_controller, str
        ):
            raise FederationAuthorityError("sender_address_did_mismatch")
        try:
            canonical_namespace_domain = canonical_protocol_domain(namespace_domain)
        except FederationAuthorityError as exc:
            raise FederationAuthorityError("sender_address_did_mismatch") from exc
        if canonical_namespace_domain != domain:
            raise FederationAuthorityError("sender_address_did_mismatch")
        if not validate_did(namespace_controller):
            raise FederationAuthorityError("sender_registry_protocol_invalid")
        if authority.selection == "dns" and not namespace_controlled_by(
            authority, domain, namespace_controller, namespace.get("delegation")
        ):
            raise FederationAuthorityError("sender_address_did_mismatch")
        return namespace, namespace_controller

    async def _object(
        self,
        client: RegistryHTTP,
        path: str,
        *,
        bypass_cache: bool,
        not_found_reason: str,
    ) -> dict[str, Any]:
        value = await client.get_json(
            path, bypass_cache=bypass_cache, not_found_reason=not_found_reason
        )
        if not isinstance(value, dict):
            raise FederationAuthorityError("sender_registry_protocol_invalid")
        return value

    async def expire_generation(self, authority_generation: int) -> None:
        expired = [key for key in self._clients if key[2] == authority_generation]
        for key in expired:
            client = self._clients.pop(key)
            await client.aclose()

    async def aclose(self) -> None:
        clients = tuple(self._clients.values())
        self._clients.clear()
        for client in clients:
            await client.aclose()
