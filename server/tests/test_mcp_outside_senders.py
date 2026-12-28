"""Which registry an MCP reader asks about a sender: the one of the sender's domain.

Two servers, each on a registry of its own, with real DNS between them. The
rule is docs/identity-messaging-contract.md, "Readers that show a message's text".
"""

import asyncio
import contextlib
import json
import time
from uuid import uuid4

import awid.registry
import pytest
import pytest_asyncio
from awid.did import did_key_from_signing_key
from awid.registry_transport import (
    MAX_NAMED_REGISTRY_READS,
    MAX_READS_PER_NAMED_REGISTRY,
)
from awid.signing import sign_message
from chat_pair_support import _actor, _send, _stored
from chat_pair_support import route_pair as route_pair
from nacl.signing import SigningKey
from request_signing import team_auth
from starlette.requests import Request

from aweb.application_state import application_registry_client
from aweb.federation.domain_registry import LookupFailures, PageRegistry
from aweb.mcp.server import create_mcp_app
from aweb.messaging.kinds import MessageKind
from aweb.messaging import sender_reading
from aweb.messaging.sender_reading import sender_readings

STALE = "Who sent this message could not be checked now."


@pytest_asyncio.fixture
async def pair(route_pair):
    """The pair, and the MCP app on the server of the reader."""
    node = route_pair.target
    app = node.server.app
    mcp = create_mcp_app(
        db_infra=node.server.db,
        redis=app.state.redis,
        registry_client=application_registry_client(app.state),
        public_origin=node.origin,
        federation_authority=app.state.federation_authority,
    )
    app.mount("/mcp", mcp)
    await mcp.startup()
    try:
        yield route_pair
    finally:
        await mcp.shutdown()


async def _tool(actor, name, **arguments):
    response = await actor.node.client.post(
        "/mcp/",
        content=json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        ).encode(),
        auth=team_auth(
            actor.sk, actor.did, actor.node.team_id, actor.encoded_certificate
        ),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


async def _written(sender, reader):
    """A mail and a chat message of the sender's, accepted by the reader's server."""
    mail, _ = await _send(sender, reader, "mail")
    assert mail.status_code == 200, mail.text
    chat, submitted = await _send(sender, reader, "chat")
    assert chat.status_code == 200, chat.text
    return str(submitted.cid)


async def _everywhere(reader, session):
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    [chat] = (await _tool(reader, "read_chat", conversation_id=session))["messages"]
    [pending] = (await _tool(reader, "check_chats"))["pending"]
    [thread] = (await _tool(reader, "list_threads"))["conversations"]
    return {
        "check_mail": (mail, "body"),
        "read_chat": (chat, "body"),
        "check_chats": (pending, "last_message"),
        "list_threads": (thread, "last_message_preview"),
    }


def _record(pair, node, domain=None, *, controller=None, registry=None):
    domain = domain or node.domain
    pair.dns.records[(f"_awid.{domain}", "TXT")] = [
        f'"awid=v1;controller={controller or node.team_did};'
        f'registry={registry or node.registry_origin}"'
    ]


async def _forget(pair):
    """What the reader's server keeps of the sender's registry, out of mind."""
    redis = pair.target.server.app.state.redis
    origin = pair.source.registry_origin
    if keys := [key async for key in redis.scan_iter(match=f"awid:*:{origin}:*")]:
        await redis.delete(*keys)


async def _a_moment_later(pair, domain):
    """The failure that is kept for a moment, past it."""
    redis = pair.target.server.app.state.redis
    assert await redis.delete(LookupFailures._key(domain)) == 1


async def _page(pair, domains, *, before_reading=lambda: None):
    """The newest mails of a page are from ``domains``, or addresses, all signed by
    one outside sender; the oldest is a teammate's. Its readings, and the teammate's."""
    outside, reader = pair.source.global_actor, pair.target.global_actor
    teammate = await _actor(pair.target, "teammate", global_identity=True)
    rows = []
    for sender in (outside, teammate):
        response, submitted = await _send(sender, reader, "mail")
        assert response.status_code == 200, response.text
        rows.append(dict(await _stored(reader, "mail", submitted)))
    stranger, own = rows
    page = []
    for domain in domains:
        address = domain if "/" in domain else f"{domain}/{outside.alias}"
        signed = json.dumps(json.loads(stranger["signed_payload"]) | {"from": address})
        page.append(
            stranger
            | {
                "from_address": address,
                "signed_payload": signed,
                "signature": sign_message(outside.sk, signed.encode()),
            }
        )
    before_reading()
    node = pair.target
    *strangers, below = await sender_readings(
        Request({"type": "http", "app": node.server.app}),
        node.server.db,
        [*page, own],
        kind=MessageKind.MAIL,
        own_did_keys=[reader.did],
    )
    return strangers, below


@pytest.mark.asyncio
async def test_an_honest_sender_of_another_domain_reads_as_the_sender(pair):
    sender, reader = pair.source.global_actor, pair.target.global_actor
    session = await _written(sender, reader)
    for tool, (message, text) in (await _everywhere(reader, session)).items():
        assert message["verification_status"] == "verified", (tool, message)
        assert message["content_withheld"] is False, (tool, message)
        assert message[text], (tool, message)


@pytest.mark.asyncio
@pytest.mark.parametrize("left_at_home", [False, True])
async def test_a_sender_that_its_domains_registry_contradicts_is_withheld(
    pair, left_at_home
):
    """The address is somebody else's now, at the registry that the domain names,
    also where the reader's own registry still gives it to the sender."""
    sender, reader = pair.source.global_actor, pair.target.global_actor
    session = await _written(sender, reader)
    if left_at_home:
        home, domain = pair.target, sender.node.domain
        controller = await home.registry.ensure_namespace(domain=domain)
        await home.registry_client.register_did(sender.did, sender.sk)
        await home.registry_client.register_address(
            domain, sender.alias, sender.stable, controller, sender.did
        )
    other = await _actor(pair.source, "other", global_identity=True)
    await pair.source.registry_client.reassign_address(
        sender.node.domain, sender.alias, other.stable, sender.node.team_sk
    )
    await _forget(pair)
    for tool, (message, text) in (await _everywhere(reader, session)).items():
        assert message["verification_status"] == "identity_mismatch", (tool, message)
        assert not message[text], (tool, message)


@pytest.mark.asyncio
async def test_a_domain_that_moved_is_asked_where_it_is_now(pair):
    """The registry it left still has the old holder; the one it names, a new one."""
    sender, reader = pair.source.global_actor, pair.target.global_actor
    session = await _written(sender, reader)
    registry = pair.target.registry
    controller = await registry.ensure_namespace(domain=sender.node.domain)
    controller_did = did_key_from_signing_key(controller)
    held = await pair.target.registry_client.register_did(controller_did, controller)
    await pair.target.registry_client.register_address(
        sender.node.domain, sender.alias, held.did_aw, controller, controller_did
    )
    _record(
        pair,
        sender.node,
        controller=controller_did,
        registry=pair.target.registry_origin,
    )
    for tool, (message, _) in (await _everywhere(reader, session)).items():
        assert message["verification_status"] == "identity_mismatch", (tool, message)


@pytest.mark.asyncio
async def test_a_registry_that_holds_the_domain_for_another_key_says_nothing(pair):
    """Its record names a new controller, and the registry has the old one's."""
    sender, reader = pair.source.global_actor, pair.target.global_actor
    session = await _written(sender, reader)
    _record(
        pair,
        sender.node,
        controller=did_key_from_signing_key(bytes(SigningKey.generate())),
    )
    for tool, (message, text) in (await _everywhere(reader, session)).items():
        assert message["verification_status"] == "verification_stale", (tool, message)
        assert message[text], (tool, message)


@pytest.mark.asyncio
@pytest.mark.parametrize("gone", ["record", "registry"])
async def test_what_cannot_be_asked_now_is_no_mismatch_and_verifies_later(pair, gone):
    sender, reader = pair.source.global_actor, pair.target.global_actor
    session = await _written(sender, reader)
    kept = dict(pair.dns.records)
    if gone == "record":
        # Two records contradict each other, so DNS gives no usable answer.
        name = (f"_awid.{sender.node.domain}", "TXT")
        pair.dns.records[name] = [
            *kept[name],
            f'"awid=v1;controller={pair.target.team_did};registry=http://127.0.0.1:9"',
        ]
    else:
        _record(pair, sender.node, registry="http://127.0.0.1:9")
    for tool, (message, text) in (await _everywhere(reader, session)).items():
        assert message["verification_status"] == "verification_stale", (tool, message)
        assert message[text], (tool, message)
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert mail["sender_notice"] == STALE
    # A page listed again at once does not ask at once again.
    asked = pair.dns.queries.total()
    pair.dns.records.update(kept)
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert mail["verification_status"] == "verification_stale", mail
    assert pair.dns.queries.total() == asked
    await _a_moment_later(pair, sender.node.domain)
    for tool, (message, _) in (await _everywhere(reader, session)).items():
        assert message["verification_status"] == "verified", (tool, message)


@pytest.mark.asyncio
async def test_a_page_asks_a_domains_dns_and_its_namespace_once(pair):
    """However many of its senders the page has; each sender is asked about once."""
    reader = pair.target.global_actor
    for number in range(4):
        sender = await _actor(pair.source, f"sender{number}", global_identity=True)
        mail, _ = await _send(sender, reader, "mail")
        assert mail.status_code == 200, mail.text
    await _forget(pair)
    domain = pair.source.domain
    pair.source.registry_calls.clear()
    name = (f"_awid.{domain}", "TXT")
    asked = pair.dns.queries[name]
    page = (await _tool(reader, "check_mail", limit=50))["messages"]
    assert [m["verification_status"] for m in page] == ["verified"] * 4
    calls = [path for _, path in pair.source.registry_calls]
    assert calls.count(f"/v1/namespaces/{domain}") == 1, calls
    assert len([path for path in calls if "/addresses/sender" in path]) == 4, calls
    assert pair.dns.queries[name] - asked == 1
    # And a second read asks that registry nothing.
    pair.source.registry_calls.clear()
    await _tool(reader, "check_mail", unread_only=False)
    assert pair.source.registry_calls == []


@pytest.mark.asyncio
async def test_only_the_registry_that_a_domain_names_can_say_no_such_address(pair):
    """A domain without a record is asked at the reader's own registry, whose
    silence about it proves nothing."""
    sender, reader = pair.source.global_actor, pair.target.global_actor
    await _written(sender, reader)
    await _forget(pair)
    del pair.dns.records[(f"_awid.{sender.node.domain}", "TXT")]
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert mail["verification_status"] == "verification_stale", mail
    assert mail["body"], mail


@contextlib.asynccontextmanager
async def _registries_that_hang(pair):
    """Twenty domains, at two registries that take the call and never answer.
    Gives the domains, and whether so many are open together within so many
    seconds."""
    changed, count = asyncio.Condition(), 0

    async def silent(reader, writer):
        nonlocal count
        async with changed:
            count += 1
            changed.notify_all()
        try:
            await reader.read()
        finally:
            count -= 1
            writer.close()

    async def open_together(number, seconds):
        try:
            async with asyncio.timeout(seconds), changed:
                await changed.wait_for(lambda: count >= number)
        except TimeoutError:
            return False
        return True

    servers = [await asyncio.start_server(silent, "127.0.0.1", 0) for _ in range(2)]
    domains = [f"slow{number}-{uuid4().hex[:8]}.test" for number in range(20)]
    for number, domain in enumerate(domains):
        port = servers[number % 2].sockets[0].getsockname()[1]
        _record(pair, pair.source, domain, registry=f"http://127.0.0.1:{port}")
    try:
        yield domains, open_together
    finally:
        for server in servers:
            server.close()


@pytest.mark.asyncio
async def test_a_registry_that_hangs_holds_no_page_and_no_teammate(pair, monkeypatch):
    monkeypatch.setattr(sender_reading, "_PAGE_SECONDS", 1.0)
    async with (
        _registries_that_hang(pair) as (domains, _),
        asyncio.timeout(None) as limit,
    ):
        # Of the reading alone: a busy machine takes its time to write the mail.
        strangers, below = await _page(
            pair,
            domains,
            before_reading=lambda: limit.reschedule(
                asyncio.get_running_loop().time() + 6
            ),
        )
    assert {reading.status.value for reading in strangers} == {"verification_stale"}
    assert not any(reading.withheld for reading in strangers)
    assert below.status.value == "verified", below


@pytest.mark.asyncio
async def test_eight_outside_domains_are_open_at_once(pair, monkeypatch):
    # Not how fast: they start one after the other, each behind its charge to the
    # reader's budget in the database. That is a weakness and no promise. A gate had
    # 3 of the 8 in a second, which is what about 0.3 s for a charge gives.
    monkeypatch.setattr(sender_reading, "_PAGE_SECONDS", 120.0)
    async with _registries_that_hang(pair) as (domains, open_together):
        page = asyncio.create_task(_page(pair, domains))
        try:
            assert await open_together(8, 60), "fewer than eight are open at once"
            assert not await open_together(9, 1), "more than eight are open at once"
        finally:
            page.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await page


@pytest.mark.asyncio
async def test_a_page_of_many_domains_is_bounded_and_a_teammate_is_not(
    pair, monkeypatch
):
    """The newest mails are a stranger's, each from a domain of its own. How long
    the page waits is another test's matter: here a slow machine has time for all
    that the budget gives, 50 and one more each second."""
    page_seconds = 60
    monkeypatch.setattr(sender_reading, "_PAGE_SECONDS", float(page_seconds))
    domains = [
        f"d{number}-{uuid4().hex[:8]}.test" for number in range(50 + 2 * page_seconds)
    ]
    for domain in domains:
        _record(pair, pair.source, domain)
    pair.source.registry_calls.clear()
    began = []
    strangers, below = await _page(
        pair, domains, before_reading=lambda: began.append(time.monotonic())
    )
    refilled = int(time.monotonic() - began[0]) + 1
    assert below.status.value == "verified", below
    asked = {
        path.split("/")[3]
        for _, path in pair.source.registry_calls
        if path.startswith("/v1/namespaces/d")
    }
    # The newest are asked first. The registry that their records name does not
    # have them; whom nobody asked about is not checked now.
    assert 50 <= len(asked) <= 50 + refilled, sorted(asked)
    assert asked == set(domains[: len(asked)]), sorted(asked)
    words = [reading.status.value for reading in strangers]
    beyond = len(domains) - len(asked)
    assert words == ["identity_mismatch"] * len(asked) + ["verification_stale"] * beyond

    # It is not the one of the reader's sends.
    answered, _ = await _send(
        pair.target.global_actor, pair.source.global_actor, "mail"
    )
    assert answered.status_code == 200, answered.text


@pytest.mark.asyncio
async def test_a_page_listed_again_reads_the_own_namespace_from_the_cache(pair):
    await _page(pair, [])
    pair.target.registry_calls.clear()
    reader = pair.target.global_actor
    page = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert {m["verification_status"] for m in page} == {"verified"}
    assert ("GET", f"/v1/namespaces/{pair.target.domain}") not in (
        pair.target.registry_calls
    )


@pytest.mark.asyncio
async def test_an_old_answer_of_an_outside_registry_is_read_again_with_the_page(
    pair, monkeypatch
):
    """The page's client is closed with it, so no refresh behind it would come."""
    sender, reader = pair.source.global_actor, pair.target.global_actor
    await _written(sender, reader)
    await _forget(pair)
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert mail["verification_status"] == "verified", mail
    other = await _actor(pair.source, "other", global_identity=True)
    await pair.source.registry_client.reassign_address(
        sender.node.domain, sender.alias, other.stable, sender.node.team_sk
    )
    now = awid.registry._cache_now
    later = awid.registry._ADDRESS_CACHE_TTL_SECONDS + 1
    monkeypatch.setattr(awid.registry, "_cache_now", lambda: now() + later)
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert mail["verification_status"] == "identity_mismatch", mail


@contextlib.asynccontextmanager
async def _registry_that_answers(answer):
    """A registry that a stranger runs: ``answer(path)`` is what it says."""

    async def serve(reader, writer):
        path = (await reader.readuntil(b"\r\n\r\n")).split(b" ", 2)[1].decode()
        body = answer(path)
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        server.close()


def _namespace(pair, domain):
    return json.dumps(
        {
            "namespace_id": str(uuid4()),
            "domain": domain,
            "controller_did": pair.source.team_did,
            "verification_status": "verified",
            "created_at": "2026-12-24T00:00:00Z",
        }
    ).encode()


async def _kept_as_failed(pair, domain):
    return await LookupFailures(pair.target.server.app.state.redis).recent(domain)


ANSWERS = {
    "an empty object": b"{}",
    "a list": b"[]",
    "null": b"null",
    "a number": b"7",
    "a page": b"<html>",
    "bytes that are no text": b"\xff\xfe",
    "wrong types": b'{"domain": 1, "did_aw": [], "namespace_id": {}, "delivery": 3}',
    "nested without an end": b"[" * 200_000,
    "more than a registry says": b"[" + b" " * 3_000_000 + b"]",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("asked", ["address", "namespace"])
@pytest.mark.parametrize("answer", ANSWERS)
async def test_whatever_an_outside_registry_answers_is_its_own_senders_matter(
    pair, asked, answer
):
    """A sender may run the registry that their domain names."""
    domain = f"bad-{uuid4().hex[:8]}.test"

    def says(path):
        if asked == "address" and path.endswith(domain):
            return _namespace(pair, domain)
        return ANSWERS[answer]

    async with _registry_that_answers(says) as origin:
        _record(pair, pair.source, domain, registry=origin)
        # Beside it, the honest sender's own domain, and a teammate's mail.
        (bad, honest), below = await _page(pair, [domain, pair.source.domain])
    assert bad.status.value == "verification_stale", bad
    assert honest.status.value == "verified", honest
    assert below.status.value == "verified", below


@pytest.mark.asyncio
@pytest.mark.parametrize("held", ["nothing", "the size", "the count"])
async def test_an_outside_registry_has_the_limits_of_one(pair, held):
    """Not those of the server's own; and its reads count with all such reads."""
    sender = pair.source.global_actor
    domain = f"right-{uuid4().hex[:8]}.test"
    address = json.dumps(
        {
            "address_id": str(uuid4()),
            "domain": domain,
            "name": sender.alias,
            "did_aw": sender.stable,
            "current_did_key": sender.did,
            "created_at": "2026-12-24T00:00:00Z",
        }
    ).encode()
    if held == "the size":
        address += b" " * 64 * 1024

    def says(path):
        return _namespace(pair, domain) if path.endswith(domain) else address

    reads = pair.target.server.app.state.awid_registry_client.named_registry_reads
    with contextlib.ExitStack() as others:
        if held == "the count":
            for number in range(MAX_NAMED_REGISTRY_READS):
                others.enter_context(reads.one(f"http://other{number}.test"))
        async with _registry_that_answers(says) as origin:
            _record(pair, pair.source, domain, registry=origin)
            [reading], below = await _page(pair, [domain])
    expected = "verified" if held == "nothing" else "verification_stale"
    assert reading.status.value == expected, reading
    # The refusal is this server's, so it is kept against nobody.
    assert not await _kept_as_failed(pair, domain)
    assert below.status.value == "verified", below


@pytest.mark.asyncio
async def test_without_the_federation_authority_the_own_registry_says_nothing_of_others(
    pair, monkeypatch
):
    def no_authority():
        monkeypatch.setattr(pair.target.server.app.state, "federation_authority", None)
        pair.target.registry_calls.clear()

    [outside], below = await _page(
        pair, [pair.source.domain], before_reading=no_authority
    )
    assert outside.status.value == "verification_stale", outside
    assert below.status.value == "verified", below
    assert not [c for c in pair.target.registry_calls if pair.source.domain in c[1]]


@pytest.mark.asyncio
async def test_a_domain_that_the_page_cut_short_is_not_kept_as_failed(
    pair, monkeypatch
):
    """What is kept is for every reader, so it must be the domain's own failure."""
    monkeypatch.setattr(sender_reading, "_PAGE_SECONDS", 4.0)
    monkeypatch.setattr(sender_reading, "_SILENT_SECONDS", 2.5)

    async def silent(reader, _writer):
        await reader.read()

    async def slow(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        await asyncio.sleep(2)
        writer.close()

    hanging, late = [await asyncio.start_server(silent, "127.0.0.1", 0) for _ in "12"]
    slower = await asyncio.start_server(slow, "127.0.0.1", 0)
    # Eight are asked at once: one that hangs from the start, and seven that make
    # way after two seconds for the last.
    asked = [(hanging, "silent"), *[(slower, f"slow{n}") for n in range(7)]]
    asked.append((late, "late"))
    domains = []
    for server, name in asked:
        domains.append(f"{name}-{uuid4().hex[:8]}.test")
        port = server.sockets[0].getsockname()[1]
        _record(pair, pair.source, domains[-1], registry=f"http://127.0.0.1:{port}")
    try:
        strangers, below = await _page(pair, domains)
    finally:
        for server in (hanging, late, slower):
            server.close()
    assert {reading.status.value for reading in strangers} == {"verification_stale"}
    assert below.status.value == "verified", below
    assert await _kept_as_failed(pair, domains[0])
    assert not await _kept_as_failed(pair, domains[-1])


@pytest.mark.asyncio
async def test_a_large_answer_is_judged_and_not_kept_in_the_cache(pair):
    sender = pair.source.global_actor
    domain = f"large-{uuid4().hex[:8]}.test"

    def says(path):
        if path.endswith(domain):
            return _namespace(pair, domain)
        return json.dumps(
            {
                "address_id": str(uuid4()),
                "domain": domain,
                "name": sender.alias,
                "did_aw": sender.stable,
                "current_did_key": sender.did,
                "created_at": "2026" * 10_000,
            }
        ).encode()

    async with _registry_that_answers(says) as origin:
        _record(pair, pair.source, domain, registry=origin)
        [reading], _ = await _page(pair, [domain])
    assert reading.status.value == "verified", reading
    redis = pair.target.server.app.state.redis
    sizes = {
        key: await redis.strlen(key) async for key in redis.scan_iter(f"*{domain}*")
    }
    assert sizes and max(sizes.values()) <= PageRegistry._KEPT_BYTES, sizes


@contextlib.asynccontextmanager
async def _registry_that_takes_its_time(pair, domains):
    """The registry of ``domains``, which has every address the sender signs. Gives
    how many it is asked at once, and the most there were."""
    sender = pair.source.global_actor
    asked = [0, 0]

    async def slow(reader, writer):
        path = (await reader.readuntil(b"\r\n\r\n")).split(b" ", 2)[1].decode()
        asked[0] += 1
        asked[1] = max(asked)
        await asyncio.sleep(0.05)
        domain, *address = path.split("/")[3:]
        if address:
            body = json.dumps(
                {
                    "address_id": str(uuid4()),
                    "domain": domain,
                    "name": address[-1],
                    "did_aw": sender.stable,
                    "current_did_key": sender.did,
                    "created_at": "2026-12-24T00:00:00Z",
                }
            ).encode()
        else:
            body = _namespace(pair, domain)
        asked[0] -= 1
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(slow, "127.0.0.1", 0)
    for domain in domains:
        port = server.sockets[0].getsockname()[1]
        _record(pair, pair.source, domain, registry=f"http://127.0.0.1:{port}")
    try:
        yield asked
    finally:
        server.close()


@pytest.mark.asyncio
async def test_a_page_asks_a_registry_no_more_than_it_admits(pair):
    """Many senders at one registry are all checked: the page takes turns."""
    domains = [f"many{n}-{uuid4().hex[:8]}.test" for n in range(3)]
    async with _registry_that_takes_its_time(pair, domains) as asked:
        strangers, _ = await _page(
            pair, [f"{domain}/s{n}" for domain in domains for n in range(8)]
        )
    assert [reading.status.value for reading in strangers] == ["verified"] * 24
    assert asked[1] <= MAX_READS_PER_NAMED_REGISTRY


@pytest.mark.asyncio
async def test_a_domain_that_answers_is_not_kept_as_failed_for_its_many_senders(
    pair, monkeypatch
):
    monkeypatch.setattr(sender_reading, "_PAGE_SECONDS", 4.0)
    monkeypatch.setattr(sender_reading, "_SILENT_SECONDS", 2.0)
    # Eight domains share the page's turns, so the busy one is asked one by one.
    busy, *others = [f"busy{n}-{uuid4().hex[:8]}.test" for n in range(8)]
    async with _registry_that_takes_its_time(pair, [busy, *others]):
        strangers, _ = await _page(
            pair, [*(f"{busy}/s{n}" for n in range(150)), *(f"{d}/s" for d in others)]
        )
    words = {reading.status.value for reading in strangers[:150]}
    assert words == {"verified", "verification_stale"}, "the page ended before it did"
    assert not await _kept_as_failed(pair, busy)
