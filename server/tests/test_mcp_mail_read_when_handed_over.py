"""check_mail marks a mail read only once it can be handed over.

The person's client may give up while the custody opens their mail, and the
custody may not answer: both leave the mail unread, so the next check lists it.
The MCP app is served as a host serves it, over real HTTP and behind the host's
own proxy authentication; only the custody that opens the mail is the test's.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from awid.e2ee_keys import build_encryption_key_assertion
from aweb.e2ee_messages import generate_x25519_keypair
from aweb.federation.activation import build_federation_authority_activation
from aweb.internal_auth import (
    ProxyHeaderTrust,
    ProxyVerificationConfig,
    build_internal_auth_header_value,
)
from aweb.mcp.server import create_mcp_app
from aweb.mcp.signing import HostedMessageDecryptionError
from chat_pair_support import _listener, _origin, _socket
from messaging_actor_support import register_messaging_actors
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401  (fixture)
from test_mcp_encrypted_message_verification import _custody

__all__ = ["privacy_app"]

SECRET = "handed-over-disposable-proxy-secret"
# A bound on what the test waits for, never a pause.
WITHIN = 10.0


def _person(actor) -> dict:
    """The actor as the custody that holds their keys knows them."""
    private_key, public_key = generate_x25519_keypair()
    return {
        "agent_id": actor.agent_id,
        "address": actor.address,
        "did": actor.did_key,
        "stable_id": actor.stable_id,
        "team_id": TEAM,
        "signing_key": actor.signing_key,
        "private_key": private_key,
        "encryption_key": build_encryption_key_assertion(
            signing_key=actor.signing_key,
            identity_did=actor.did_key,
            identity_stable_id=actor.stable_id,
            encryption_public_key=public_key,
            custody="hosted_custodial",
            now=datetime.now(timezone.utc),
        ),
    }


@asynccontextmanager
async def _served(app):
    sock: socket.socket = _socket()
    async with _listener(app, sock):
        async with httpx.AsyncClient(base_url=_origin(sock), timeout=WITHIN) as client:
            yield client


@pytest_asyncio.fixture
async def hosted(privacy_app):  # noqa: F811
    """The MCP app in a host that forwards a person's agents, m and bond."""
    env = privacy_app
    actors = await register_messaging_actors(env, team_id=TEAM, aliases=("m", "bond"))
    encryptor, opens = _custody(_person(actors["m"]), _person(actors["bond"]))
    custody = SimpleNamespace(opens=opens)
    origin = env.app.state.public_origin
    authority = build_federation_authority_activation(env.infra, public_origin=origin)
    mcp = create_mcp_app(
        db_infra=env.infra,
        redis=env.redis,
        registry_client=env.app.state.awid_registry_client,
        federation_authority=authority,
        public_origin=origin,
        hosted_encryptor=encryptor,
        hosted_decryptor=lambda **asked: custody.opens(**asked),
        proxy_verification=ProxyVerificationConfig(
            trust=ProxyHeaderTrust.SHARED_SECRET, shared_secret=SECRET
        ),
    )
    host = FastAPI()
    host.state = env.app.state
    host.mount("/mcp", mcp)
    await mcp.startup()
    # What the server under the host tells of the request it serves now.
    request = SimpleNamespace(receive=None, over=asyncio.Event())

    async def observed(scope, receive, send):
        request.receive = receive
        request.over.clear()
        try:
            await host(scope, receive, send)
        finally:
            request.over.set()

    async with _served(observed) as client:

        async def call(alias, name, **arguments):
            principal = str(uuid4())
            response = await client.post(
                "/mcp/",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "X-Team-ID": TEAM,
                    "X-User-ID": principal,
                    "X-AWEB-Actor-ID": actors[alias].agent_id,
                    "X-AWEB-Auth": build_internal_auth_header_value(
                        secret=SECRET,
                        team_id=TEAM,
                        principal_type="u",
                        principal_id=principal,
                        actor_id=actors[alias].agent_id,
                    ),
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                },
            )
            assert response.status_code == 200, response.text
            answer = json.loads(response.json()["result"]["content"][0]["text"])
            assert "error" not in answer, answer
            return answer

        async def unread() -> set[str]:
            rows = await env.db.fetch_all(
                "SELECT message_id FROM {{tables.messages}} WHERE read_at IS NULL"
            )
            return {str(row["message_id"]) for row in rows}

        try:
            yield SimpleNamespace(
                call=call, unread=unread, custody=custody, request=request
            )
        finally:
            await mcp.shutdown()
            await authority.aclose()


@pytest.mark.asyncio
async def test_mail_stays_unread_when_the_client_leaves_while_it_is_opened(hosted):
    sent = await hosted.call("m", "send_mail", to="bond", subject="Doc", body="Hello")
    opens, asked, left = hosted.custody.opens, asyncio.Event(), asyncio.Event()

    async def slow(**kwargs):
        asked.set()
        await left.wait()
        # The server has seen it too: what it receives next is the end.
        assert (await hosted.request.receive())["type"] == "http.disconnect"
        return await opens(**kwargs)

    hosted.custody.opens = slow
    checking = asyncio.create_task(hosted.call("bond", "check_mail"))
    async with asyncio.timeout(WITHIN):
        await asked.wait()
        checking.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await checking
        left.set()
        await hosted.request.over.wait()
    assert await hosted.unread() == {sent["message_id"]}

    hosted.custody.opens = opens
    [message] = (await hosted.call("bond", "check_mail"))["messages"]
    assert (message["body"], message["read"]) == ("Hello", True)
    assert await hosted.unread() == set()


@pytest.mark.asyncio
async def test_a_page_is_opened_together_and_what_was_not_opened_stays_unread(hosted):
    sent = [
        (await hosted.call("m", "send_mail", to="bond", subject=word, body=word))[
            "message_id"
        ]
        for word in ("one", "two", "three")
    ]
    opens, together = hosted.custody.opens, asyncio.Barrier(len(sent))

    async def one_unanswered(*, row, **kwargs):
        async with asyncio.timeout(WITHIN / 2):
            await together.wait()
        if str(row["message_id"]) == sent[1]:
            raise HostedMessageDecryptionError("signer_timed_out")
        return await opens(row=row, **kwargs)

    hosted.custody.opens = one_unanswered
    page = {
        one["message_id"]: one
        for one in (await hosted.call("bond", "check_mail"))["messages"]
    }
    assert [page[one]["body"] for one in sent] == ["one", "", "three"]
    assert [page[one]["read"] for one in sent] == [True, False, True]
    assert page[sent[1]]["content_notice"] == "signer_timed_out"
    assert await hosted.unread() == {sent[1]}

    hosted.custody.opens = opens
    [message] = (await hosted.call("bond", "check_mail"))["messages"]
    assert (message["message_id"], message["body"]) == (sent[1], "two")
    assert await hosted.unread() == set()
