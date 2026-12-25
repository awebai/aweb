"""Which registry an MCP reader asks about a sender: the one of the sender's domain.

Two servers, each on a registry of its own, with real DNS between them. The
rule is docs/identity-messaging-contract.md, "Readers that show a message's text".
"""

import json

import pytest
import pytest_asyncio
from awid.did import did_key_from_signing_key
from awid.external_authority import RegistryAuthority
from chat_pair_support import _actor, _send
from chat_pair_support import route_pair as route_pair
from nacl.signing import SigningKey
from request_signing import team_auth

from aweb.application_state import application_registry_client
from aweb.mcp.server import create_mcp_app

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


async def _give_address(node, domain, name, did_aw):
    await node.registry.db.execute(
        "INSERT INTO {{tables.public_addresses}} (namespace_id, name, name_key, did_aw) "
        "SELECT namespace_id, $2, $2, $3 FROM {{tables.dns_namespaces}} WHERE domain=$1",
        domain,
        name,
        did_aw,
    )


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
        await pair.target.registry.ensure_namespace(domain=sender.node.domain)
        await pair.target.registry_client.register_did(sender.did, sender.sk)
        await _give_address(
            pair.target, sender.node.domain, sender.alias, sender.stable
        )
    other = await _actor(pair.source, "other", global_identity=True)
    await pair.source.registry.db.execute(
        "UPDATE {{tables.public_addresses}} SET did_aw=$1 WHERE did_aw=$2",
        other.stable,
        sender.stable,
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
    await _give_address(pair.target, sender.node.domain, sender.alias, held.did_aw)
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
    pair.dns.records.update(kept)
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
    """A domain without a record is asked at the default registry, whose silence
    about it proves nothing."""
    sender, reader = pair.source.global_actor, pair.target.global_actor
    await _written(sender, reader)
    activation = pair.target.server.app.state.federation_authority

    async def no_record(domain):
        return RegistryAuthority(
            selection="public_default",
            authority_name="",
            controller_did=None,
            inherited=False,
            registry_explicit=False,
            registry_origin=pair.target.registry_origin,
        )

    activation._discover_registry_authority = no_record
    [mail] = (await _tool(reader, "check_mail", unread_only=False))["messages"]
    assert mail["verification_status"] == "verification_stale", mail
    assert mail["body"], mail
