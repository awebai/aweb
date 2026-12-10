"""What a registry that somebody's domain names can make this server do.

Anyone with a domain chooses that registry, so the server reads only public
addresses there, and a bounded time, size and number of answers. Only DNS
answers, resolved addresses and the last step of a request are the test's own.
"""

import asyncio
import socket
import threading

import httpx
import pytest

from awid import registry_transport
from awid.external_registry import SystemHostResolver
from awid.registry import MalformedIDStatusError, RegistryClient, RegistryError
from test_id_status_registry import CASE, HOME, OTHER, STATUS, status
from test_id_status_registry import build as build, world as world

__all__ = ["build", "world"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "addresses",
    [
        ("127.0.0.1",),
        ("10.0.0.1",),
        ("172.17.0.1",),
        ("192.168.1.1",),
        ("100.100.100.200",),
        ("169.254.169.254",),
        ("0.0.0.0",),
        ("::1",),
        ("fe80::1",),
        ("fd00:ec2::254",),
        ("::ffff:169.254.169.254",),
        ("64:ff9b::a9fe:a9fe",),
        ("1.1.1.1", "169.254.169.254"),
    ],
)
async def test_a_named_registry_with_an_address_that_is_not_public_is_not_called(
    world, build, monkeypatch, addresses
):
    async def resolve_all(self, hostname):
        return addresses

    monkeypatch.setattr(SystemHostResolver, "resolve_all", resolve_all)
    world.names = OTHER
    client = build(HOME)
    try:
        _, verdict = await status(client)
    finally:
        await client.aclose()
    assert verdict["reason"] == "evidence_unavailable"
    assert world.asked == []


@pytest.mark.asyncio
async def test_the_address_called_is_the_one_that_was_checked(
    world, build, monkeypatch
):
    """A name that answers another address a moment later does not move the call."""
    answers, called = [("1.1.1.1",), ("169.254.169.254",)], []

    async def resolve_all(self, hostname):
        return answers.pop(0)

    async def send(self, request):
        called.append((request.url.host, request.extensions["sni_hostname"]))
        return httpx.Response(200, json=STATUS)

    monkeypatch.setattr(SystemHostResolver, "resolve_all", resolve_all)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    world.names = OTHER
    client = build(HOME)
    try:
        _, verdict = await status(client)
    finally:
        await client.aclose()
    assert verdict == CASE["expected"]
    assert called == [("1.1.1.1", "registry.other.example")]
    assert len(answers) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
async def test_a_redirect_is_not_followed(world, build, monkeypatch, code):
    called = []

    async def send(self, request):
        called.append(request.url.host)
        return httpx.Response(
            code, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
        )

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    world.names = OTHER
    client = build(HOME)
    try:
        _, verdict = await status(client)
    finally:
        await client.aclose()
    assert verdict["reason"] == "evidence_unavailable"
    assert called == ["1.1.1.1"]


READS = {
    "status": lambda client: client.fetch_id_certificate_status(
        STATUS["domain"], {}, registry_origin=OTHER
    ),
    "feed": lambda client: client.revocation_feed_range(registry_url=OTHER, after=0),
    "key": lambda client: client.registry_signing_key(registry_url=OTHER),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("read", READS.values(), ids=READS)
@pytest.mark.parametrize("extra, fits", [(0, True), (1, False)])
async def test_an_answer_past_the_limit_is_refused(monkeypatch, read, extra, fits):
    answer = b'{"did_key": "did:key:z"}'
    body = answer + b" " * (128 * 1024 - len(answer) + extra)

    async def resolve_all(self, hostname):
        return ("1.1.1.1",)

    async def send(self, request):
        return httpx.Response(200, content=body)

    monkeypatch.setattr(SystemHostResolver, "resolve_all", resolve_all)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    client = RegistryClient(HOME)
    try:
        if fits:
            assert await read(client)
        else:
            with pytest.raises((ValueError, MalformedIDStatusError), match="size"):
                await read(client)
    finally:
        await client.aclose()


class Held:
    """Registries that answer when they are told to."""

    def __init__(self, monkeypatch):
        self.calls: list[str] = []
        self.now = 0
        self.most = 0
        self.released = asyncio.Event()

        async def resolve_all(_self, hostname):
            return ("1.1.1.1",)

        async def send(_self, request):
            if request.headers["Host"] == "registry.home.example":
                return httpx.Response(200, json={"did_key": "home"})
            self.calls.append(request.headers["Host"])
            self.now += 1
            self.most = max(self.most, self.now)
            try:
                await self.released.wait()
            finally:
                self.now -= 1
            return httpx.Response(200, json={"did_key": "other"})

        monkeypatch.setattr(SystemHostResolver, "resolve_all", resolve_all)
        monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)


async def _settle():
    for _ in range(50):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_a_slow_registry_holds_few_reads_and_none_of_anothers(monkeypatch):
    held, client = Held(monkeypatch), RegistryClient(HOME)
    most = registry_transport.MAX_READS_PER_NAMED_REGISTRY
    try:
        reads = [
            asyncio.create_task(client.registry_signing_key(registry_url=OTHER))
            for _ in range(most * 3)
        ]
        await _settle()
        assert held.calls == ["registry.other.example"] * most
        third = asyncio.create_task(
            client.registry_signing_key(registry_url="https://third.example")
        )
        await _settle()
        assert held.calls[most:] == ["third.example"]
        # Those waiting are still answered, once there is room.
        held.released.set()
        assert await asyncio.gather(*reads, third) == ["other"] * (most * 3 + 1)
        assert client._named_registry_reads._of == {}
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_many_registries_hold_a_bounded_number_and_never_the_home_ones(
    monkeypatch,
):
    held, client = Held(monkeypatch), RegistryClient(HOME)
    most = registry_transport.MAX_NAMED_REGISTRY_READS
    try:
        reads = [
            asyncio.create_task(
                client.registry_signing_key(registry_url=f"https://r{n}.example")
            )
            for n in range(most + 20)
        ]
        await _settle()
        assert len(held.calls) == most
        assert await client.registry_signing_key(registry_url=HOME) == "home"
        held.released.set()
        await asyncio.gather(*reads)
        assert (len(held.calls), held.most) == (most + 20, most)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_a_read_that_gets_no_turn_ends_in_its_own_time(monkeypatch):
    held, client = Held(monkeypatch), RegistryClient(HOME, timeout_seconds=0.2)
    most = registry_transport.MAX_READS_PER_NAMED_REGISTRY
    try:
        ended = await asyncio.gather(
            *(client.registry_signing_key(registry_url=OTHER) for _ in range(most + 1)),
            return_exceptions=True,
        )
        assert [type(end) for end in ended] == [RegistryError] * (most + 1)
        assert held.most == most
        # Reads that ended give their turns back.
        held.released.set()
        assert await client.registry_signing_key(registry_url=OTHER) == "other"
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_slow_lookups_of_named_registries_leave_the_others_threads(monkeypatch):
    """A name whose DNS never answers holds a thread long after its read ended."""
    released, real = threading.Event(), socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host.endswith(".slow.example"):
            released.wait()
            raise socket.gaierror("no answer")
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    client = RegistryClient(HOME, timeout_seconds=0.2)
    try:
        ended = await asyncio.gather(
            *(
                client.registry_signing_key(registry_url=f"https://r{n}.slow.example")
                for n in range(100)
            ),
            return_exceptions=True,
        )
        assert {type(end) for end in ended} == {RegistryError}
        async with asyncio.timeout(5):
            assert await asyncio.get_running_loop().getaddrinfo("127.0.0.1", 443)
    finally:
        released.set()
        await client.aclose()
