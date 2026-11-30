"""MCP mail and chat tools fire the same mutation hooks as their REST routes.

Exercised through the real mounted MCP app and the REST app over ASGI, with
real PostgreSQL. The embedding application's ``on_mutation`` callback, the
Redis chat-session publish and the agent wake publisher are recorded at their
boundaries.
"""

import asyncio
from contextlib import AsyncExitStack
import json
import os
from datetime import datetime
from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from redis.asyncio import Redis
from awid.registry import RegistryClient
from aweb.api import create_app
from aweb.db import DatabaseInfra
from tests.real_stack import REGISTRY_URL
from did_key_fixtures import named_did_key, named_signing_key

from awid.signing import sign_message
from aweb.internal_auth import build_internal_auth_header_value
from aweb.mcp.server import create_mcp_app
from aweb.mcp.signing import HostedMessageSigningResult, canonical_signed_payload
from aweb.mutation_hooks import create_mutation_handler
from awid.identity_observation import IdentityKind
from messaging_actor_support import register_creator_chain
from nacl.signing import SigningKey
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _signed_team_headers,
)

TEAM = "mutation-parity:local"
INTERNAL_SECRET = "mutation-parity-test-secret"

MESSAGE_SENT_KEYS = {
    "team_id",
    "from_agent_id",
    "from_did",
    "from_did_aw",
    "to_agent_id",
    "from_alias",
    "message_id",
    "conversation_id",
    "to_alias",
    "subject",
    "priority",
    "content_mode",
}
CHAT_SENT_KEYS = {
    "team_id",
    "session_id",
    "conversation_id",
    "message_id",
    "from_agent_id",
    "from_alias",
    "from_did",
    "from_did_aw",
    "to_aliases",
    "preview",
    "content_mode",
}
ACKNOWLEDGED_KEYS = {
    "team_id",
    "agent_id",
    "alias",
    "message_id",
    "from_alias",
    "subject",
    "content_mode",
}


class _RecordingWakes:
    def __init__(self, publisher):
        self.publisher = publisher
        self.submitted = []

    def submit(self, wakes):
        self.submitted.append({key: set(kinds) for key, kinds in wakes.items()})
        self.publisher.submit(wakes)

    async def close(self):
        await self.publisher.close()


@pytest_asyncio.fixture
async def server(real_stack, shared_test_database, monkeypatch):
    """Actual registry admission, HTTP/MCP auth and Redis publications."""
    # The VM uses pgdbm's configured fixture, without this local-runner marker.
    monkeypatch.delenv("TEST_DATABASE_URL", raising=False)
    monkeypatch.setenv("AWID_REGISTRY_URL", REGISTRY_URL)
    monkeypatch.setenv("AWEB_DATABASE_URL", shared_test_database.dsn)
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", INTERNAL_SECRET)
    db = real_stack.aweb_db
    # The named team is stable across fixture instances. Do not model an
    # unrelated controller rotation inside a shared serving-cache lifetime.
    namespace_key = named_signing_key("mutation-parity-namespace")
    namespace_did = named_did_key("mutation-parity-namespace")
    team_key = named_signing_key("mutation-parity-team")
    team_did = named_did_key("mutation-parity-team")
    async with (
        Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis,
        AsyncExitStack() as cleanup,
    ):
        infra = DatabaseInfra()
        await infra.initialize(shared_pool=shared_test_database.pool)
        cleanup.push_async_callback(infra.close)
        app = create_app(
            db_infra=infra,
            redis=redis,
            public_origin="http://test",
            awid_transport=real_stack.awid,
            # Namespace authority answers from the stack's own AWID.
            domain_verifier=real_stack.awid_registry.namespace_authority,
            host_runs_outbox_recovery=True,
        )
        await cleanup.enter_async_context(app.router.lifespan_context(app))
        registry: RegistryClient = app.state.awid_registry_client
        await registry.register_namespace("local", namespace_did, namespace_key)
        await registry.register_team(
            domain="local",
            name="mutation-parity",
            display_name="Mutation parity",
            team_did_key=team_did,
            visibility="public",
            namespace_controller_signing_key=namespace_key,
        )
        keys, agents, workspaces, dids, certificates = {}, {}, {}, {}, {}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as connecting:
            for alias in ("pilot", "bob"):
                sk, _, did = _make_keypair()
                keys[alias] = (sk, did)
                mapping = await registry.register_did(did, sk)
                dids[alias] = mapping.did_aw
                # Each member is a root-issued agent with a registered chain.
                await register_creator_chain(
                    SimpleNamespace(registry=real_stack.awid_registry, app=app),
                    kind=IdentityKind.AGENT,
                    stable_id=mapping.did_aw,
                    key=SigningKey(sk),
                )
                await registry.register_address(
                    "local", alias, mapping.did_aw, namespace_key, current_did_key=did
                )
                certificate = _make_certificate(
                    team_key,
                    team_did,
                    did,
                    team_id=TEAM,
                    certificate_id=f"parity-{alias}",
                    member_did_aw=mapping.did_aw,
                    member_address=f"local/{alias}",
                    alias=alias,
                    identity_scope="global",
                )
                encoded = _encode_certificate(certificate)
                await registry.register_team_certificate(
                    "local",
                    "mutation-parity",
                    team_controller_signing_key=team_key,
                    certificate_id=certificate["certificate_id"],
                    member_did_key=did,
                    member_did_aw=mapping.did_aw,
                    member_address=f"local/{alias}",
                    alias=alias,
                    identity_scope="global",
                    certificate=encoded,
                )
                certificates[alias] = encoded
                body = b"{}"
                response = await connecting.post(
                    "/v1/connect",
                    content=body,
                    headers={
                        **_signed_team_headers(sk, did, TEAM, encoded, body),
                        "Content-Type": "application/json",
                    },
                )
                assert response.status_code == 200, response.text
                connected = response.json()
                agents[alias] = connected["agent_id"]
                workspaces[alias] = UUID(connected["workspace_id"])
        mutations, published = [], []

        async def record_mutation(event_type, context):
            mutations.append((event_type, dict(context)))

        async def signer(**kwargs):
            alias = next(
                alias
                for alias, agent_id in agents.items()
                if agent_id == kwargs["agent_id"]
            )
            sk, did_key = keys[alias]
            signed = canonical_signed_payload(dict(kwargs["payload"]))
            return HostedMessageSigningResult(
                from_did=did_key,
                signing_key_id=did_key,
                signed_payload=signed,
                signature=sign_message(sk, signed.encode()),
            )

        # The library app owns its ordinary MCP mount; the host extends it
        # through the released public constructor on the same serving clients.
        mcp = create_mcp_app(
            db_infra=infra,
            redis=redis,
            registry_client=registry,
            hosted_signer=signer,
            public_origin=app.state.public_origin,
        )
        app.mount("/parity-mcp", mcp)
        await mcp.startup()
        cleanup.push_async_callback(mcp.shutdown)
        app.state.on_mutation = record_mutation
        async with redis.pubsub() as stream:
            await stream.psubscribe(
                "events:*", f"team-events:{TEAM}", "chat-session:*", "parity-barrier:*"
            )
            barrier_channel = f"parity-barrier:{uuid4()}"

            async def collect_publications():
                # Same Redis backend, real subscribed frames, bounded by an
                # explicit marker after the HTTP handler's awaited writes.
                marker = uuid4().hex
                await redis.publish(barrier_channel, marker)
                async with asyncio.timeout(5):
                    while True:
                        frame = await stream.get_message(
                            ignore_subscribe_messages=True, timeout=1
                        )
                        if frame is None:
                            continue
                        if (
                            frame["channel"] == barrier_channel
                            and frame["data"] == marker
                        ):
                            return
                        published.append((frame["channel"], json.loads(frame["data"])))

            await collect_publications()
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:

                async def mcp_result(alias, tool, **arguments):
                    principal = str(uuid4())
                    headers = {
                        "Accept": "application/json, text/event-stream",
                        "X-Team-ID": TEAM,
                        "X-User-ID": principal,
                        "X-AWEB-Actor-ID": agents[alias],
                        "X-AWEB-Auth": build_internal_auth_header_value(
                            secret=INTERNAL_SECRET,
                            team_id=TEAM,
                            principal_type="u",
                            principal_id=principal,
                            actor_id=agents[alias],
                        ),
                    }
                    response = await client.post(
                        "/parity-mcp/",
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": tool, "arguments": arguments},
                        },
                    )
                    assert response.status_code == 200, response.text
                    result = response.json()
                    assert "error" not in result, result
                    await collect_publications()
                    return json.loads(result["result"]["content"][0]["text"])

                async def mcp_call(alias, tool, **arguments):
                    result = await mcp_result(alias, tool, **arguments)
                    assert "error" not in result, result
                    return result

                async def rest_response(alias, method, path, body=None):
                    sk, did = keys[alias]
                    content = json.dumps(body).encode() if body is not None else b""
                    response = await client.request(
                        method,
                        path,
                        content=content,
                        headers={
                            "Content-Type": "application/json",
                            **_signed_team_headers(
                                sk, did, TEAM, certificates[alias], content
                            ),
                        },
                    )
                    await collect_publications()
                    return response

                async def rest_call(alias, method, path, body=None):
                    response = await rest_response(alias, method, path, body)
                    assert response.status_code == 200, response.text
                    return response.json()

                async def rest_post(alias, path, body=None):
                    return await rest_call(alias, "POST", path, body)

                async def rest_mail(
                    alias, *, body, to_alias=None, conversation_id=None
                ):
                    target = (
                        {"to_alias": to_alias}
                        if to_alias
                        else {"conversation_id": conversation_id}
                    )
                    return await rest_post(
                        alias,
                        "/v1/messages",
                        {**target, "subject": "status", "body": body},
                    )

                yield SimpleNamespace(
                    db=db,
                    app=app,
                    agents=agents,
                    workspaces=workspaces,
                    dids=dids,
                    keys=keys,
                    mutations=mutations,
                    redis=redis,
                    published=published,
                    mcp_call=mcp_call,
                    mcp_result=mcp_result,
                    rest_post=rest_post,
                    rest_mail=rest_mail,
                    rest_call=rest_call,
                    rest_response=rest_response,
                )


def _published(server, channel):
    return [payload["type"] for name, payload in server.published if name == channel]


def _events(server, event_type):
    return [context for kind, context in server.mutations if kind == event_type]


@pytest.mark.asyncio
async def test_mcp_send_mail_fires_message_sent_like_rest(server):
    # No pilot/bob mail pair exists yet: the new-conversation path.
    fresh = await server.mcp_call(
        "pilot", "send_mail", to="bob", subject="new", body="fresh", plaintext=True
    )
    rest = await server.rest_mail("bob", to_alias="pilot", body="from rest")
    # The caller explicitly selects the conversation-continuation path.
    continued = await server.mcp_call(
        "pilot",
        "send_mail",
        conversation_id=fresh["conversation_id"],
        subject="re",
        body="reply",
        plaintext=True,
    )
    assert continued["conversation_id"] == fresh["conversation_id"]
    rest_continued = await server.rest_mail(
        "bob", conversation_id=fresh["conversation_id"], body="rest reply"
    )
    assert rest_continued["conversation_id"] == fresh["conversation_id"]

    events = _events(server, "message.sent")
    assert [event["message_id"] for event in events] == [
        fresh["message_id"],
        rest["message_id"],
        continued["message_id"],
        rest_continued["message_id"],
    ]
    mcp_events, rest_event = [events[0], events[2]], events[1]
    assert set(rest_event) == MESSAGE_SENT_KEYS
    # A continuation names the recipient's member recorded on the conversation,
    # the one whose event stream the delivery is published to.
    assert set(events[3]) == MESSAGE_SENT_KEYS
    assert events[3]["to_agent_id"] == server.agents["pilot"]
    assert events[3]["to_alias"] == "pilot"
    for event, sent in zip(mcp_events, (fresh, continued), strict=True):
        assert set(event) == set(rest_event)
        assert event["team_id"] == TEAM
        assert event["from_agent_id"] == server.agents["pilot"]
        assert event["to_agent_id"] == server.agents["bob"]
        assert event["to_alias"] == "bob"
        assert event["from_alias"] == "pilot"
        assert event["from_did_aw"] == server.dids["pilot"]
        assert event["conversation_id"] == sent["conversation_id"]
        assert event["content_mode"] == "legacy_plaintext_v1"
        assert event["priority"] == "normal"
    assert [event["subject"] for event in mcp_events] == ["new", "re"]


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["mcp", "rest"])
async def test_a_mail_reply_reaches_the_recipients_event_stream(server, via):
    opened = await server.mcp_call(
        "bob", "send_mail", to="pilot", subject="new", body="open", plaintext=True
    )
    server.app.state.on_mutation = create_mutation_handler(
        server.redis, server.app.state.db
    )

    if via == "mcp":
        await server.mcp_call(
            "pilot",
            "send_mail",
            conversation_id=opened["conversation_id"],
            body="reply",
            plaintext=True,
        )
    else:
        await server.rest_mail(
            "pilot", conversation_id=opened["conversation_id"], body="reply"
        )

    assert _published(server, f"events:{server.agents['bob']}") == ["message.delivered"]


@pytest.mark.asyncio
async def test_mcp_check_mail_fires_message_acknowledged_once_per_message(server):
    first = await server.rest_mail("bob", to_alias="pilot", body="one")
    second = await server.rest_mail("bob", to_alias="pilot", body="two")

    await server.mcp_call("pilot", "check_mail")
    acknowledged = _events(server, "message.acknowledged")
    assert sorted(event["message_id"] for event in acknowledged) == sorted(
        [first["message_id"], second["message_id"]]
    )
    for event in acknowledged:
        assert set(event) == ACKNOWLEDGED_KEYS
        assert event["team_id"] == TEAM
        assert event["agent_id"] == server.agents["pilot"]
        assert event["alias"] == "pilot"
        assert event["from_alias"] == "bob"
        assert event["subject"] == "status"
        assert event["content_mode"] == "legacy_plaintext_v1"

    # Already-read mail is not acknowledged again.
    await server.mcp_call("pilot", "check_mail", unread_only=False)
    assert len(_events(server, "message.acknowledged")) == 2


@pytest.mark.asyncio
async def test_check_mail_acknowledges_like_the_ack_route(server):
    by_route = await server.rest_mail("bob", to_alias="pilot", body="one")
    by_tool = await server.rest_mail("bob", to_alias="pilot", body="two")
    wakes = server.app.state.agent_wake_publisher = _RecordingWakes(
        server.app.state.agent_wake_publisher
    )

    async def stored_read_at():
        rows = await server.db.fetch_all(
            "SELECT message_id, read_at FROM {{tables.messages}} WHERE message_id = ANY($1::uuid[])",
            [UUID(by_route["message_id"]), UUID(by_tool["message_id"])],
        )
        return {str(row["message_id"]): row["read_at"] for row in rows}

    acknowledged = await server.rest_post(
        "pilot", f"/v1/messages/{by_route['message_id']}/ack"
    )
    # The tool acknowledges the unread mail it returns: the one the route left.
    await server.mcp_call("pilot", "check_mail")

    events = _events(server, "message.acknowledged")
    assert [event["message_id"] for event in events] == [
        by_route["message_id"],
        by_tool["message_id"],
    ]
    route_event, tool_event = (
        {**event, "message_id": "<this message>"} for event in events
    )
    assert tool_event == route_event
    assert route_event == {
        "team_id": TEAM,
        "agent_id": server.agents["pilot"],
        "alias": "pilot",
        "message_id": "<this message>",
        "from_alias": "bob",
        "subject": "status",
        "content_mode": "legacy_plaintext_v1",
    }
    assert wakes.submitted == [{f"did:{server.dids['pilot']}": {"mail"}}] * 2
    read_at = await stored_read_at()
    assert read_at[by_route["message_id"]] == datetime.fromisoformat(
        acknowledged["acknowledged_at"]
    )
    assert read_at[by_tool["message_id"]] is not None

    # Mail that is already read is acknowledged again by neither.
    await server.rest_post("pilot", f"/v1/messages/{by_tool['message_id']}/ack")
    await server.mcp_call("pilot", "check_mail", unread_only=False)
    assert len(_events(server, "message.acknowledged")) == 2
    assert len(wakes.submitted) == 2
    assert await stored_read_at() == read_at


@pytest.mark.asyncio
async def test_mcp_send_chat_fires_chat_message_sent_like_rest(server):
    opened = await server.mcp_call(
        "pilot", "send_chat", to="bob", message="hello bob", plaintext=True
    )
    continued = await server.mcp_call(
        "pilot",
        "send_chat",
        conversation_id=opened["conversation_id"],
        message="still there?",
        plaintext=True,
    )

    sent = _events(server, "chat.message_sent")
    assert [event["message_id"] for event in sent] == [
        opened["message_id"],
        continued["message_id"],
    ]
    for event in sent:
        assert set(event) == CHAT_SENT_KEYS
        assert event["team_id"] == TEAM
        assert event["session_id"] == opened["conversation_id"]
        assert event["conversation_id"] == opened["conversation_id"]
        assert event["from_agent_id"] == server.agents["pilot"]
        assert event["from_alias"] == "pilot"
        assert event["from_did_aw"] == server.dids["pilot"]
        assert event["to_aliases"] == ["bob"]
        assert event["content_mode"] == "legacy_plaintext_v1"
    assert [event["preview"] for event in sent] == ["hello bob", "still there?"]


@pytest.mark.asyncio
async def test_mcp_mark_chat_read_publishes_read_receipt_like_rest(server):
    opened = await server.mcp_call(
        "bob", "send_chat", to="pilot", message="ping", plaintext=True
    )
    session_id = opened["conversation_id"]
    before = len(server.published)

    marked = await server.mcp_call(
        "pilot",
        "mark_chat_read",
        conversation_id=session_id,
        message_ids=[opened["message_id"]],
    )
    assert marked["messages_marked"] == 1
    receipts = [
        payload
        for channel, payload in server.published[before:]
        if payload.get("signal_type") == "read_receipt"
    ]
    assert len(receipts) == 1
    assert receipts[0]["session_id"] == session_id
    assert receipts[0]["message_id"] == opened["message_id"]
    assert receipts[0]["agent_id"] == server.dids["pilot"]

    # Nothing newly read: no receipt, as on the REST route.
    again = await server.mcp_call(
        "pilot",
        "mark_chat_read",
        conversation_id=session_id,
        up_to_message_id=opened["message_id"],
    )
    assert again["messages_marked"] == 0
    assert [
        payload
        for channel, payload in server.published[before:]
        if payload.get("signal_type") == "read_receipt"
    ] == receipts


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", ["message_ids", "up_to_message_id"])
async def test_mark_chat_read_marks_like_the_read_route(server, shape):
    server.app.state.redis = server.redis
    wakes = server.app.state.agent_wake_publisher = _RecordingWakes(
        server.app.state.agent_wake_publisher
    )

    opened = await server.mcp_call(
        "bob", "send_chat", to="pilot", message="ping", plaintext=True
    )
    session_id = opened["conversation_id"]
    continued = await server.mcp_call(
        "bob",
        "send_chat",
        conversation_id=session_id,
        message="ping again",
        plaintext=True,
    )

    observed = {}
    for via, message_id in (
        ("mcp", opened["message_id"]),
        ("rest", continued["message_id"]),
    ):
        arguments = (
            {"message_ids": [message_id]}
            if shape == "message_ids"
            else {"up_to_message_id": message_id}
        )
        published, woken = len(server.published), len(wakes.submitted)

        marked = []
        # The second call finds nothing left to mark.
        for _ in range(2):
            if via == "mcp":
                result = await server.mcp_call(
                    "pilot", "mark_chat_read", conversation_id=session_id, **arguments
                )
            else:
                result = await server.rest_post(
                    "pilot", f"/v1/chat/sessions/{session_id}/read", arguments
                )
            marked.append(result["messages_marked"])

        read_by = await server.db.fetch_all(
            """SELECT agent_id FROM {{tables.chat_message_reads}}
               WHERE session_id = $1 AND did = $3 AND message_id = $2""",
            UUID(session_id),
            UUID(message_id),
            server.dids["pilot"],
        )
        receipt = await server.db.fetch_one(
            """SELECT agent_id, last_read_message_id FROM {{tables.chat_read_receipts}}
               WHERE session_id = $1 AND did = $2""",
            UUID(session_id),
            server.dids["pilot"],
        )
        observed[via] = {
            "marked": marked,
            "read_by": [str(row["agent_id"]) for row in read_by],
            "receipt_by": str(receipt["agent_id"]),
            "receipt_names_the_message": receipt["last_read_message_id"]
            == UUID(message_id),
            "signals": [
                (
                    payload["agent_id"],
                    payload["session_id"] == session_id,
                    payload["message_id"] == message_id,
                )
                for _, payload in server.published[published:]
                if payload.get("signal_type") == "read_receipt"
            ],
            "wakes": wakes.submitted[woken:],
        }

    assert observed["mcp"] == observed["rest"]
    assert observed["rest"] == {
        "marked": [1, 0],
        "read_by": [server.agents["pilot"]],
        "receipt_by": server.agents["pilot"],
        "receipt_names_the_message": True,
        "signals": [(server.dids["pilot"], True, True)],
        "wakes": [{f"did:{server.dids['pilot']}": {"chat"}}] * 2,
    }
