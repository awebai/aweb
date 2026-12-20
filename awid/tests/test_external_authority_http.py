from __future__ import annotations

import asyncio
import json
import socket
import ssl
import struct
import time

import pytest
import trustme

from awid.external_http import PinnedRegistryHTTP
from awid.federation_errors import FederationAuthorityError


def _tls_contexts() -> tuple[ssl.SSLContext, ssl.SSLContext]:
    ca = trustme.CA()
    certificate = ca.issue_cert("registry.test")
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certificate.configure_cert(server)
    client = ssl.create_default_context()
    ca.configure_trust(client)
    return server, client


@pytest.mark.asyncio
async def test_pinned_tls_dials_selected_ip_and_preserves_hostname() -> None:
    observed: dict[str, object] = {"requests": 0, "sni": None}
    server_context, client_context = _tls_contexts()
    server_context.set_servername_callback(
        lambda _socket, server_name, _context: observed.__setitem__("sni", server_name)
    )

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        request = await reader.readuntil(b"\r\n\r\n")
        observed["requests"] = int(observed["requests"]) + 1
        observed["request"] = request
        body = b'{"ok":true}'
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("127.0.0.1",),
        authority_generation=7,
        ssl_context=client_context,
    )
    try:
        assert await client.get_json("/v1/test") == {"ok": True}
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()

    assert observed["requests"] == 1
    assert observed["sni"] == "registry.test"
    request = observed["request"]
    assert b"Host: registry.test:" + str(port).encode() in request
    assert b"Accept-Encoding: identity" in request
    assert b"Authorization:" not in request
    assert b"Cookie:" not in request


@pytest.mark.asyncio
async def test_pinned_transport_never_follows_redirect() -> None:
    requests: list[bytes] = []
    server_context, client_context = _tls_contexts()

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        requests.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(
            b"HTTP/1.1 302 Found\r\nLocation: https://internal.example/secret\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("127.0.0.1",),
        authority_generation=8,
        ssl_context=client_context,
    )
    try:
        with pytest.raises(FederationAuthorityError) as raised:
            await client.get_json("/redirect")
        assert raised.value.reason == "sender_registry_protocol_invalid"
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()
    assert len(requests) == 1


@pytest.mark.asyncio
async def test_pinned_transport_bounds_identity_encoded_json() -> None:
    server_context, client_context = _tls_contexts()

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        body = json.dumps({"value": "x" * 128}).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("127.0.0.1",),
        authority_generation=9,
        max_response_bytes=32,
        ssl_context=client_context,
    )
    try:
        with pytest.raises(FederationAuthorityError) as raised:
            await client.get_json("/large")
        assert raised.value.reason == "sender_identity_evidence_too_large"
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()


def _json_handler(status: bytes, body: bytes, seen: list[str], name: str):
    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        seen.append(name)
        writer.write(
            b"HTTP/1.1 "
            + status
            + b"\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    return handle


async def _beside_on_ipv6(handle, port: int, ssl_context: ssl.SSLContext):
    """A second listener on [::1] at the IPv4 listener's port, or a skip where
    the host has no IPv6 loopback."""
    try:
        return await asyncio.start_server(handle, "::1", port, ssl=ssl_context)
    except OSError as exc:
        pytest.skip(f"no IPv6 loopback listener on this host: {exc}")


@pytest.mark.asyncio
async def test_a_refused_connection_advances_to_the_next_admitted_address() -> None:
    # The registry listens on 127.0.0.1 only and [::1] is admitted first: the
    # refused connection, before any HTTP response, moves to 127.0.0.1 under
    # the same origin, hostname and generation, and later requests stay there.
    server_context, client_context = _tls_contexts()
    seen: list[str] = []
    server = await asyncio.start_server(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv4"),
        "127.0.0.1",
        0,
        ssl=server_context,
    )
    port = server.sockets[0].getsockname()[1]
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
    )
    try:
        assert await client.get_json("/v1/first") == {"ok": True}
        assert client.selected_ip == "127.0.0.1"
        assert await client.get_json("/v1/second") == {"ok": True}
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()
    assert seen == ["ipv4", "ipv4"]
    assert client.pool_key == (
        f"https://registry.test:{port}",
        ("::1", "127.0.0.1"),
        7,
    )


@pytest.mark.asyncio
async def test_every_admitted_address_refused_is_registry_unavailable() -> None:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
    )
    try:
        with pytest.raises(FederationAuthorityError) as error:
            await client.get_json("/v1/test")
    finally:
        await client.aclose()
    assert error.value.reason == "sender_registry_unavailable"


@pytest.mark.asyncio
async def test_an_http_response_from_the_first_address_is_never_retried() -> None:
    server_context, client_context = _tls_contexts()
    seen: list[str] = []
    second = await asyncio.start_server(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv4"),
        "127.0.0.1",
        0,
        ssl=server_context,
    )
    port = second.sockets[0].getsockname()[1]
    first = await _beside_on_ipv6(
        _json_handler(b"503 Service Unavailable", b"{}", seen, "ipv6"),
        port,
        server_context,
    )
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
    )
    try:
        with pytest.raises(FederationAuthorityError) as error:
            await client.get_json("/v1/test")
    finally:
        await client.aclose()
        for server in (first, second):
            server.close()
            await server.wait_closed()
    assert error.value.reason == "sender_registry_unavailable"
    assert seen == ["ipv6"]


@pytest.mark.asyncio
async def test_a_tls_failure_at_the_first_address_is_never_retried() -> None:
    server_context, client_context = _tls_contexts()
    untrusted_context, _ = _tls_contexts()
    seen: list[str] = []
    second = await asyncio.start_server(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv4"),
        "127.0.0.1",
        0,
        ssl=server_context,
    )
    port = second.sockets[0].getsockname()[1]
    first = await _beside_on_ipv6(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv6"),
        port,
        untrusted_context,
    )
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
    )
    try:
        with pytest.raises(FederationAuthorityError) as error:
            await client.get_json("/v1/test")
    finally:
        await client.aclose()
        for server in (first, second):
            server.close()
            await server.wait_closed()
    assert error.value.reason == "sender_registry_tls_invalid"
    assert seen == []


@pytest.mark.asyncio
async def test_a_failure_after_the_connection_is_made_is_never_retried() -> None:
    # The first address accepts the connection, reads the request and closes
    # without an HTTP response: the request may have reached a registry, so
    # the read fails as it does today and the second address is never asked.
    server_context, client_context = _tls_contexts()
    seen: list[str] = []

    async def close_unanswered(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        seen.append("ipv6")
        writer.close()
        await writer.wait_closed()

    second = await asyncio.start_server(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv4"),
        "127.0.0.1",
        0,
        ssl=server_context,
    )
    port = second.sockets[0].getsockname()[1]
    first = await _beside_on_ipv6(close_unanswered, port, server_context)
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
    )
    try:
        with pytest.raises(FederationAuthorityError):
            await client.get_json("/v1/test")
    finally:
        await client.aclose()
        for server in (first, second):
            server.close()
            await server.wait_closed()
    assert seen == ["ipv6"]


@pytest.mark.asyncio
async def test_a_reset_during_the_tls_handshake_is_never_retried() -> None:
    # The first address accepts the TCP connection, reads the ClientHello and
    # resets: the connection was made, so the read keeps its refusal and the
    # second address is never asked, though nothing in the error names TLS.
    server_context, client_context = _tls_contexts()
    seen: list[str] = []

    async def reset_handshake(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.read(1024)
        seen.append("ipv6")
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()

    second = await asyncio.start_server(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv4"),
        "127.0.0.1",
        0,
        ssl=server_context,
    )
    port = second.sockets[0].getsockname()[1]
    try:
        first = await asyncio.start_server(reset_handshake, "::1", port)
    except OSError as exc:
        second.close()
        await second.wait_closed()
        pytest.skip(f"no IPv6 loopback listener on this host: {exc}")
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
    )
    try:
        with pytest.raises(FederationAuthorityError) as error:
            await client.get_json("/v1/test")
    finally:
        await client.aclose()
        for server in (first, second):
            server.close()
            await server.wait_closed()
    assert error.value.reason == "sender_registry_unavailable"
    assert seen == ["ipv6"]
    assert client.selected_ip == "::1"


def _stall_tcp_connects_to(monkeypatch, stalled_ip: str) -> list[str]:
    """The TCP connect to stalled_ip never completes, as to an address that
    drops every SYN; every other connect is the real one. The production pool,
    backend, connect timeout and deadline run unchanged."""
    import anyio

    attempts: list[str] = []
    real_connect = anyio.connect_tcp

    async def connect_tcp(remote_host, remote_port, **kwargs):
        attempts.append(str(remote_host))
        if str(remote_host) == stalled_ip:
            await anyio.sleep_forever()
        return await real_connect(remote_host, remote_port, **kwargs)

    monkeypatch.setattr(anyio, "connect_tcp", connect_tcp)
    return attempts


@pytest.mark.asyncio
async def test_a_connect_that_times_out_leaves_time_for_the_next_address(
    monkeypatch,
) -> None:
    # The first admitted address never answers the TCP connect: its connect
    # times out within part of the one deadline, and the second address,
    # reachable, answers before that deadline.
    server_context, client_context = _tls_contexts()
    seen: list[str] = []
    server = await asyncio.start_server(
        _json_handler(b"200 OK", b'{"ok":true}', seen, "ipv4"),
        "127.0.0.1",
        0,
        ssl=server_context,
    )
    port = server.sockets[0].getsockname()[1]
    attempts = _stall_tcp_connects_to(monkeypatch, "::1")
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
        timeout_seconds=1.0,
    )
    started = time.monotonic()
    try:
        assert await client.get_json("/v1/test") == {"ok": True}
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()
    assert time.monotonic() - started < 1.0
    assert attempts == ["::1", "127.0.0.1"]
    assert seen == ["ipv4"]
    assert client.selected_ip == "127.0.0.1"


@pytest.mark.asyncio
async def test_the_next_address_gets_only_what_remains_of_the_one_deadline(
    monkeypatch,
) -> None:
    # The first address's connect times out and the second connects but never
    # answers: the request is refused when the one deadline ends, not after a
    # fresh deadline for the second address.
    server_context, client_context = _tls_contexts()
    seen: list[str] = []

    async def never_answer(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        seen.append("ipv4")
        await asyncio.sleep(30)

    server = await asyncio.start_server(
        never_answer, "127.0.0.1", 0, ssl=server_context
    )
    port = server.sockets[0].getsockname()[1]
    attempts = _stall_tcp_connects_to(monkeypatch, "::1")
    client = PinnedRegistryHTTP(
        origin=f"https://registry.test:{port}",
        approved_ips=("::1", "127.0.0.1"),
        authority_generation=7,
        ssl_context=client_context,
        timeout_seconds=1.0,
    )
    started = time.monotonic()
    try:
        with pytest.raises(FederationAuthorityError) as error:
            await client.get_json("/v1/test")
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()
    elapsed = time.monotonic() - started
    assert error.value.reason == "sender_registry_unavailable"
    assert 1.0 <= elapsed < 1.3
    assert attempts == ["::1", "127.0.0.1"]
    assert seen == ["ipv4"]
