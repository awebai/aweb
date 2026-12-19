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

from awid import registry as registry_module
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
@pytest.mark.parametrize(
    "target",
    ["http://169.254.169.254/latest/meta-data/", "https://elsewhere.example/"],
)
async def test_a_redirect_is_not_followed(world, build, monkeypatch, code, target):
    called = []

    async def send(self, request):
        called.append(request.url.host)
        return httpx.Response(code, headers={"Location": target})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    world.names = OTHER
    client = build(HOME)
    try:
        _, verdict = await status(client)
    finally:
        await client.aclose()
    assert verdict["reason"] == "evidence_unavailable"
    assert called == ["1.1.1.1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("extra, fits", [(0, True), (1, False)])
@pytest.mark.parametrize("named", [True, False])
async def test_a_named_registrys_answer_is_limited(monkeypatch, extra, fits, named):
    answer = b'{"did_key": "did:key:z"}'
    most = registry_module.MAX_NAMED_REGISTRY_RESPONSE_BYTES
    body = answer + b" " * (most - len(answer) + extra)

    async def resolve_all(self, hostname):
        return ("1.1.1.1",)

    async def send(self, request):
        return httpx.Response(200, content=body)

    monkeypatch.setattr(SystemHostResolver, "resolve_all", resolve_all)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    client = RegistryClient(HOME)
    try:
        # The configured registry's own answers may be larger.
        read = client.registry_signing_key(registry_url=OTHER if named else HOME)
        if fits or not named:
            assert await read == "did:key:z"
        else:
            with pytest.raises(ValueError, match="maximum size"):
                await read
    finally:
        await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("depth", [500, 1500, 9000, 100_000])
async def test_a_deeply_nested_answer_is_malformed(world, build, monkeypatch, depth):
    """Whichever step its depth first defeats, no answer is a server error."""

    async def send(self, request):
        nested = b"[" * depth + b"]" * depth
        return httpx.Response(200, content=b'{"v": ' + nested + b"}")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    world.names = OTHER
    client = build(HOME)
    try:
        _, verdict = await status(client)
    except MalformedIDStatusError:
        pass
    else:
        assert verdict["identity_valid"] is not True
    finally:
        await client.aclose()


class Held:
    """Registries that answer when they are told to."""

    def __init__(self, monkeypatch):
        self.calls: list[str] = []
        self.now = 0
        self.most = 0
        self.fails = False
        self.released = asyncio.Event()

        async def resolve_all(_self, hostname):
            return ("1.1.1.1",)

        async def send(_self, request):
            if request.headers["Host"] == "registry.home.example":
                return httpx.Response(200, json={"did_key": "home"})
            self.calls.append(request.headers["Host"])
            if self.fails:
                raise httpx.ConnectError("refused", request=request)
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


async def _keys(client, *origins):
    return await asyncio.gather(
        *(client.registry_signing_key(registry_url=origin) for origin in origins),
        return_exceptions=True,
    )


def _refusals(ended):
    refused = [end for end in ended if not isinstance(end, str)]
    assert all(isinstance(end, RegistryError) for end in refused), refused
    assert all(end.status_code == 503 for end in refused)
    return len(refused)


@pytest.mark.asyncio
async def test_a_slow_registry_holds_few_reads_and_none_of_anothers(monkeypatch):
    held, client = Held(monkeypatch), RegistryClient(HOME)
    most = registry_transport.MAX_READS_PER_NAMED_REGISTRY
    try:
        reads = asyncio.create_task(_keys(client, *[OTHER] * (most + 5)))
        await _settle()
        third = asyncio.create_task(_keys(client, "https://third.example"))
        await _settle()
        assert held.calls == ["registry.other.example"] * most + ["third.example"]
        # One more is refused at once, while those are still being read.
        assert _refusals(await _keys(client, OTHER)) == 1
        held.released.set()
        assert _refusals(await reads) == 5
        assert await third == ["other"]
        # Reads that ended leave room.
        assert await _keys(client, *[OTHER] * most) == ["other"] * most
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_many_registries_hold_a_bounded_number_and_never_the_home_ones(
    monkeypatch,
):
    held, client = Held(monkeypatch), RegistryClient(HOME)
    most = registry_transport.MAX_NAMED_REGISTRY_READS
    many = [f"https://r{n}.example" for n in range(most + 20)]
    try:
        reads = asyncio.create_task(_keys(client, *many))
        await _settle()
        assert len(held.calls) == most
        assert await _keys(client, *[HOME] * 50) == ["home"] * 50
        held.released.set()
        assert _refusals(await reads) == 20
        assert (len(held.calls), held.most) == (most, most)
    finally:
        await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["timeout", "cancelled", "failed"])
async def test_a_read_that_ends_badly_leaves_room(monkeypatch, ending):
    held, client = Held(monkeypatch), RegistryClient(HOME, timeout_seconds=0.2)
    most = registry_transport.MAX_READS_PER_NAMED_REGISTRY
    held.fails = ending == "failed"
    try:
        reads = asyncio.create_task(_keys(client, *[OTHER] * most))
        await _settle()
        if ending == "cancelled":
            reads.cancel()
            with pytest.raises(asyncio.CancelledError):
                await reads
        else:
            assert _refusals(await reads) == most
        held.fails = False
        held.released.set()
        assert await _keys(client, *[OTHER] * most) == ["other"] * most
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
