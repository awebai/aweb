"""Pinned-IP HTTP/1.1 transport for strict external registry evidence."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

import httpcore

from awid.federation_errors import FederationAuthorityError


# An address that is not the last gets at most this long, and at most half of
# what remains of the request's one deadline, to accept a TCP connection, so
# that a silent address leaves time for the next. It is the federated delivery
# transport's connect budget (aweb server, federation/transport.py,
# FALLBACK_CONNECT_TIMEOUT_SECONDS).
FALLBACK_CONNECT_TIMEOUT_SECONDS = 2.0


class _TCPConnectFailed(httpcore.ConnectError):
    """The TCP connect itself failed: no connection to the address was made."""


class _TCPConnectTimedOut(httpcore.ConnectTimeout):
    """The TCP connect itself timed out: no connection to the address was made."""


class _ConnectPhaseBackend(httpcore.AsyncNetworkBackend):
    """The pool's network backend, marking a failure of the TCP connect itself
    apart from every failure after it, such as the TLS handshake, which
    httpcore reports with the same exception types."""

    def __init__(self) -> None:
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self, *args: Any, **kwargs: Any
    ) -> httpcore.AsyncNetworkStream:
        try:
            return await self._backend.connect_tcp(*args, **kwargs)
        except httpcore.ConnectTimeout as exc:
            raise _TCPConnectTimedOut(str(exc)) from exc
        except httpcore.ConnectError as exc:
            raise _TCPConnectFailed(str(exc)) from exc

    async def connect_unix_socket(
        self, *args: Any, **kwargs: Any
    ) -> httpcore.AsyncNetworkStream:
        return await self._backend.connect_unix_socket(*args, **kwargs)

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate registry JSON field")
        fields[key] = value
    return fields


@dataclass
class PinnedRegistryHTTP:
    """A transport generation that cannot resolve or redirect after validation."""

    origin: str
    approved_ips: tuple[str, ...]
    authority_generation: int
    timeout_seconds: float = 5.0
    max_response_bytes: int = 10 * 1024 * 1024
    max_error_bytes: int = 64 * 1024
    ssl_context: ssl.SSLContext | None = None
    selected_ip: str | None = None
    _pool: httpcore.AsyncConnectionPool = field(init=False, repr=False)
    _scheme: str = field(init=False, repr=False)
    _hostname: str = field(init=False, repr=False)
    _port: int = field(init=False, repr=False)
    _host_header: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        parsed = urlsplit(self.origin)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise FederationAuthorityError("sender_registry_origin_forbidden")
        if not self.approved_ips or self.authority_generation < 1:
            raise FederationAuthorityError("sender_registry_origin_forbidden")
        canonical_ips: list[str] = []
        for value in self.approved_ips:
            try:
                canonical = str(ipaddress.ip_address(value))
            except ValueError as exc:
                raise FederationAuthorityError(
                    "sender_registry_origin_forbidden"
                ) from exc
            if canonical not in canonical_ips:
                canonical_ips.append(canonical)
        if self.selected_ip is None:
            self.selected_ip = canonical_ips[0]
        else:
            try:
                self.selected_ip = str(ipaddress.ip_address(self.selected_ip))
            except ValueError as exc:
                raise FederationAuthorityError(
                    "sender_registry_origin_forbidden"
                ) from exc
            if self.selected_ip not in canonical_ips:
                raise FederationAuthorityError("sender_registry_origin_forbidden")
        self.approved_ips = tuple(canonical_ips)
        self._scheme = parsed.scheme
        self._hostname = parsed.hostname.lower()
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        default_port = 443 if parsed.scheme == "https" else 80
        self._host_header = self._hostname
        if self._port != default_port:
            self._host_header = f"{self._host_header}:{self._port}"
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=self.ssl_context,
            proxy=None,
            max_connections=4,
            max_keepalive_connections=4,
            keepalive_expiry=min(self.timeout_seconds, 5.0),
            http1=True,
            http2=False,
            retries=0,
            network_backend=_ConnectPhaseBackend(),
        )

    @property
    def pool_key(self) -> tuple[str, tuple[str, ...], int]:
        return (self.origin, self.approved_ips, self.authority_generation)

    def _url(self, path: str, ip: str | None = None) -> str:
        if not path.startswith("/") or path.startswith("//"):
            raise FederationAuthorityError("sender_registry_protocol_invalid")
        ip = ip or self.selected_ip
        assert ip is not None
        host = f"[{ip}]" if ":" in ip else ip
        default_port = 443 if self._scheme == "https" else 80
        authority = host if self._port == default_port else f"{host}:{self._port}"
        return f"{self._scheme}://{authority}{path}"

    async def get_json(
        self,
        path: str,
        *,
        bypass_cache: bool = False,
        not_found_reason: str = "sender_identity_not_found",
    ) -> Any:
        return await self._request_json(
            path, bypass_cache=bypass_cache, not_found_reason=not_found_reason
        )

    async def read_namespace_status(self, domain: str) -> Any:
        from awid.id_certificates import namespace_epoch_request

        return await self._request_json(
            "/v1/id-certificates/status",
            bypass_cache=True,
            not_found_reason="sender_identity_not_found",
            request_body=json.dumps(namespace_epoch_request(domain)).encode("ascii"),
            reject_duplicate_members=True,
        )

    async def _request_json(
        self,
        path: str,
        *,
        bypass_cache: bool,
        not_found_reason: str,
        request_body: bytes | None = None,
        reject_duplicate_members: bool = False,
    ) -> Any:
        headers: list[tuple[bytes, bytes]] = [
            (b"Host", self._host_header.encode("ascii")),
            (b"Accept", b"application/json"),
            (b"Accept-Encoding", b"identity"),
            (b"User-Agent", b"aweb-federation-authority/1"),
            (b"Connection", b"keep-alive"),
        ]
        if request_body is not None:
            headers.extend(
                (
                    (b"Content-Type", b"application/json"),
                    (b"Content-Length", str(len(request_body)).encode("ascii")),
                )
            )
        if bypass_cache:
            headers.append((b"Cache-Control", b"no-cache"))
        timeout = {
            "connect": self.timeout_seconds,
            "read": self.timeout_seconds,
            "write": self.timeout_seconds,
            "pool": self.timeout_seconds,
        }
        # Only a TCP connect that fails or times out, so that no connection to
        # the address was made, moves to the next admitted address of this same
        # origin and generation, within the one deadline. Every failure after
        # the connection is made, the TLS handshake's included, and any HTTP
        # response keep their refusal. A reachable address stays selected for
        # later requests.
        selected = self.selected_ip
        candidates = [selected] + [ip for ip in self.approved_ips if ip != selected]
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(self.timeout_seconds) as deadline:
                for index, ip in enumerate(candidates):
                    attempt_timeout = timeout
                    if index < len(candidates) - 1:
                        remaining = deadline.when() - loop.time()
                        attempt_timeout = {
                            **timeout,
                            "connect": min(
                                FALLBACK_CONNECT_TIMEOUT_SECONDS, remaining / 2
                            ),
                        }
                    try:
                        response, body = await self._exchange(
                            self._request(
                                path, ip, headers, attempt_timeout, request_body
                            )
                        )
                    except (_TCPConnectFailed, _TCPConnectTimedOut):
                        if index == len(candidates) - 1:
                            raise
                        continue
                    self.selected_ip = ip
                    break
        except FederationAuthorityError:
            raise
        except (
            httpcore.ConnectTimeout,
            httpcore.ReadTimeout,
            httpcore.WriteTimeout,
            TimeoutError,
        ) as exc:
            raise FederationAuthorityError("sender_registry_unavailable") from exc
        except (httpcore.ConnectError, httpcore.NetworkError) as exc:
            if _contains_tls_error(exc):
                raise FederationAuthorityError("sender_registry_tls_invalid") from exc
            raise FederationAuthorityError("sender_registry_unavailable") from exc
        except Exception as exc:
            if _contains_tls_error(exc):
                raise FederationAuthorityError("sender_registry_tls_invalid") from exc
            raise FederationAuthorityError("sender_registry_protocol_invalid") from exc

        if 300 <= response.status < 400:
            raise FederationAuthorityError("sender_registry_protocol_invalid")
        if response.status == 404:
            raise FederationAuthorityError(not_found_reason)
        if response.status == 429 or response.status >= 500:
            raise FederationAuthorityError("sender_registry_unavailable")
        if not 200 <= response.status < 300:
            raise FederationAuthorityError("sender_registry_protocol_invalid")
        if not body:
            return {}
        try:
            return json.loads(
                body,
                object_pairs_hook=_unique_object if reject_duplicate_members else None,
            )
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise FederationAuthorityError("sender_registry_protocol_invalid") from exc

    def _request(
        self,
        path: str,
        ip: str,
        headers: list[tuple[bytes, bytes]],
        timeout: dict[str, float],
        body: bytes | None = None,
    ) -> httpcore.Request:
        return httpcore.Request(
            method=b"POST" if body is not None else b"GET",
            url=self._url(path, ip),
            headers=headers,
            content=body,
            extensions={
                "sni_hostname": self._hostname,
                "timeout": timeout,
            },
        )

    async def _exchange(
        self, request: httpcore.Request
    ) -> tuple[httpcore.Response, bytearray]:
        response = await self._pool.handle_async_request(request)
        try:
            response_headers = {
                key.decode("ascii").lower(): value.decode("latin-1")
                for key, value in response.headers
            }
            encoding = response_headers.get("content-encoding", "").strip().lower()
            if encoding not in {"", "identity"}:
                raise FederationAuthorityError("sender_registry_protocol_invalid")
            limit = (
                self.max_response_bytes
                if 200 <= response.status < 300
                else self.max_error_bytes
            )
            length = response_headers.get("content-length")
            if length is not None:
                try:
                    if int(length) > limit:
                        raise FederationAuthorityError(
                            "sender_identity_evidence_too_large"
                        )
                except ValueError as exc:
                    raise FederationAuthorityError(
                        "sender_registry_protocol_invalid"
                    ) from exc
            body = bytearray()
            async for chunk in response.aiter_stream():
                if len(body) + len(chunk) > limit:
                    raise FederationAuthorityError("sender_identity_evidence_too_large")
                body.extend(chunk)
        finally:
            await response.aclose()
        return response, body

    async def aclose(self) -> None:
        await self._pool.aclose()


def escaped_path_component(value: str) -> str:
    return quote(value, safe="")


def _contains_tls_error(exc: BaseException) -> bool:
    current: BaseException | None = exc
    while current is not None:
        if isinstance(current, (ssl.SSLError, ssl.CertificateError)):
            return True
        current = current.__cause__ or current.__context__
    return "certificate" in str(exc).lower() or "tls" in str(exc).lower()
