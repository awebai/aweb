"""What each MCP reader says of who sent the words it shows.

Real server, registry, database, Redis and mounted MCP app. The senders sign
their mail and chat with their own keys, as a client does. The rule is
docs/identity-messaging-contract.md, "Readers that show a message's text".
"""

import base64
import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

import httpx
import pytest
from awid.did import did_from_public_key
from awid.signing import canonical_json_bytes, sign_message
from messaging_actor_support import (
    add_messaging_contact,
    admit_messaging_actor,
    messaging_actor_auth,
    record_registry_requests,
)
from nacl.signing import SigningKey
from starlette.requests import Request
from test_mcp_chat_send_parity import TEAM, chat_server
from test_mcp_contacts_consumer import _public_mcp_tool

from aweb.mcp.auth import AuthContext
from aweb.mcp.tools import chat as chat_tools
from aweb.messaging.kinds import MessageKind
from aweb.messaging.sender_reading import SenderStatus, sender_readings

__all__ = ["chat_server"]

LEFT = f"The sender is no longer in the team {TEAM}."
MISMATCH = (
    "The text is withheld: the message is not confirmed as the sender's it names."
)
STALE = "Who sent this message could not be checked now."


async def _post(server, actor, path, payload):
    response = await server.client.post(
        path,
        content=json.dumps(payload).encode(),
        auth=messaging_actor_auth(actor),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _signed(sender, alias, reader, *, kind, body, conversation, subject=""):
    message_id = str(uuid4())
    timestamp = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    fields = {
        "type": kind,
        "from": sender.address or alias,
        "from_did": sender.did_key,
        "to": reader.address,
        "to_did": reader.did_key,
        "to_stable_id": reader.stable_id,
        "body": body,
        "subject": subject,
        "message_id": message_id,
        "conversation_id": conversation,
        "timestamp": timestamp,
    }
    if sender.stable_id:
        fields["from_stable_id"] = sender.stable_id
    signed = canonical_json_bytes(fields).decode()
    return {
        "body": body,
        "from_did": sender.did_key,
        "message_id": message_id,
        "timestamp": timestamp,
        "signed_payload": signed,
        "signature": sign_message(sender.signing_key, signed.encode()),
    }


async def _mail(server, sender, alias, reader, *, body, subject):
    conversation = str(uuid4())
    await _post(
        server,
        sender,
        "/v1/messages",
        {
            "to_address": reader.address,
            "subject": subject,
            "conversation_id": conversation,
            **_signed(
                sender,
                alias,
                reader,
                kind="mail",
                body=body,
                conversation=conversation,
                subject=subject,
            ),
        },
    )
    return conversation


async def _chat(server, sender, alias, reader, *, body):
    """A chat the reader opened, so that every word of the sender's is signed."""
    opened = await _post(
        server,
        reader,
        "/v1/chat/sessions",
        {"to_dids": [sender.stable_id or sender.did_key], "message": "a question"},
    )
    session = opened["session_id"]
    await _post(
        server,
        sender,
        f"/v1/chat/sessions/{session}/messages",
        _signed(sender, alias, reader, kind="chat", body=body, conversation=session),
    )
    return session


async def _sender(server, kind, alias="worker"):
    return await admit_messaging_actor(
        server.fixture,
        alias=alias,
        team_id=TEAM,
        local=kind == "local",
        address=f"acme.com/{alias}" if kind == "address" else "",
    )


async def _remove(server, actor):
    name, domain = TEAM.split(":", 1)
    certificate = json.loads(base64.b64decode(actor.certificate))
    await server.fixture.app.state.awid_registry_client.revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=server.fixture.team_sk,
        certificate_id=certificate["certificate_id"],
    )


async def _read(server, tool, **arguments):
    return await _public_mcp_tool(server, "pilot", tool, **arguments)


async def _everywhere(server, sender, session):
    """The sender's one mail and one chat message, as each reader shows them."""
    [mail] = (await _read(server, "check_mail", unread_only=False))["messages"]
    history = (await _read(server, "read_chat", conversation_id=session))["messages"]
    [chat] = [m for m in history if m["from_did"] != server.dids["pilot"]]
    [pending] = (await _read(server, "check_chats"))["pending"]
    [thread] = (await _read(server, "list_threads"))["conversations"]
    shown = {
        "check_mail": (mail, "body"),
        "read_chat": (chat, "body"),
        "check_chats": (pending, "last_message"),
        "list_threads": (thread, "last_message_preview"),
    }
    if sender.address:
        [contact] = (await _read(server, "list_contacts"))["contacts"]
        for channel in ("mail", "chat"):
            found = await _read(
                server,
                "read_contact_messages",
                contact_id=contact["contact_id"],
                channel=channel,
            )
            [message] = [m for m in found["messages"] if m["from_alias"] == "worker"]
            shown[f"read_contact_messages {channel}"] = (message, "body")
    return shown


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind,left_status",
    [
        ("local", "identity_mismatch"),
        ("id", "identity_mismatch"),
        # The registry still gives the address and the ID this key: the words
        # are the same agent's, and it is no longer in the team.
        ("address", "verified"),
    ],
)
async def test_every_reader_says_whose_the_words_are(chat_server, kind, left_status):
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, kind)
    if sender.address:
        await add_messaging_contact(server.fixture, reader, address=sender.address)
    await _mail(
        server, sender, "worker", reader, body="words in a mail", subject="its subject"
    )
    session = await _chat(server, sender, "worker", reader, body="words in a chat")

    for tool, (message, text) in (await _everywhere(server, sender, session)).items():
        assert message["verification_status"] == "verified", (tool, message)
        assert message["sender_membership"]["state"] == "active", (tool, message)
        assert message["sender_notice"] == "", (tool, message)
        assert message["content_withheld"] is False, (tool, message)
        assert message[text].startswith("words in a "), (tool, message)
        # Only an identity with a permanent ID has an address.
        if "from_address" in message:
            assert (message["from_address"] or "") == sender.address, (tool, message)

    await _remove(server, sender)
    withheld = left_status == "identity_mismatch"
    notice = f"{LEFT} {MISMATCH}" if withheld else LEFT
    for tool, (message, text) in (await _everywhere(server, sender, session)).items():
        assert message["verification_status"] == left_status, (tool, message)
        assert message["sender_membership"]["state"] == "inactive", (tool, message)
        assert message["sender_notice"] == notice, (tool, message)
        assert message["content_withheld"] is withheld, (tool, message)
        if withheld:
            # Nowhere in the message: not in its signed bytes either.
            for words in ("words in a", "its subject"):
                assert words not in json.dumps(message), (tool, message)
        else:
            assert message[text].startswith("words in a "), (tool, message)
        # The sentence is met just before the text.
        names = list(message)
        assert names.index("sender_notice") < names.index(text), (tool, names)


@pytest.mark.asyncio
async def test_a_wait_for_a_reply_says_whose_it_is(chat_server):
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, "local")
    session = await _chat(server, sender, "worker", reader, body="words in a chat")
    auth = AuthContext(
        team_id=TEAM,
        agent_id=reader.agent_id,
        alias="pilot",
        did_key=reader.did_key,
        did_aw=reader.stable_id,
        request=Request({"type": "http", "app": server.fixture.app}),
    )

    async def replies():
        found, _ = await chat_tools._wait_for_replies(
            server.fixture.infra,
            None,
            auth=auth,
            hosted_decryptor=None,
            session_id=UUID(session),
            participant_did=reader.stable_id,
            after_seq=0,
            wait_seconds=1,
        )
        return found

    [reply] = await replies()
    assert (reply["verification_status"], reply["body"]) == (
        "verified",
        "words in a chat",
    )
    await _remove(server, sender)
    [reply] = await replies()
    assert reply["verification_status"] == "identity_mismatch", reply
    assert reply["sender_notice"] == f"{LEFT} {MISMATCH}"
    assert "words in a chat" not in json.dumps(reply)


@pytest.mark.asyncio
async def test_a_registry_that_cannot_be_read_confirms_nobody(chat_server):
    server = chat_server
    env = server.fixture
    reader = server.actors["pilot"]
    sender = await _sender(server, "address")
    await _mail(server, sender, "worker", reader, body="words in a mail", subject="s")

    def unavailable(request, response):
        if "/addresses/" in request.url.path:
            return httpx.Response(503, json={"detail": "temporarily unavailable"})
        return None

    env.registry.transport.fault = unavailable
    try:
        [message] = (await _read(server, "check_mail", unread_only=False))["messages"]
    finally:
        env.registry.transport.fault = None
    assert message["verification_status"] == "verification_stale", message
    assert message["sender_notice"] == STALE
    assert message["body"] == "words in a mail"
    [message] = (await _read(server, "check_mail", unread_only=False))["messages"]
    assert message["verification_status"] == "verified", message


@pytest.mark.asyncio
async def test_mail_under_a_replaced_key_is_shown_and_says_so(chat_server):
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, "address")
    await _mail(server, sender, "worker", reader, body="words in a mail", subject="s")
    session = await _chat(server, sender, "worker", reader, body="words in a chat")
    new = SigningKey.generate()
    await server.fixture.app.state.awid_registry_client.rotate_key(
        sender.stable_id,
        new_did_key=did_from_public_key(bytes(new.verify_key)),
        old_signing_key=sender.signing_key,
        new_signing_key=bytes(new),
    )
    [mail] = (await _read(server, "check_mail"))["messages"]
    assert mail["verification_status"] == "verification_stale", mail
    assert mail["sender_notice"].startswith(
        "The key that signed this message is not the sender's key now"
    ), mail
    assert mail["body"] == "words in a mail"
    # A chat message has no receipt time to prove the key by: the client's word.
    history = (await _read(server, "read_chat", conversation_id=session))["messages"]
    [chat] = [m for m in history if m["from_did"] != server.dids["pilot"]]
    assert chat["verification_status"] == "identity_mismatch", chat
    assert chat["body"] == ""


@pytest.mark.asyncio
async def test_a_page_asks_the_registry_once_for_each_sender(chat_server):
    server = chat_server
    reader = server.actors["pilot"]
    for number in range(10):
        alias = f"worker{number}"
        sender = await _sender(server, "address", alias)
        for mail in range(5):
            await _mail(
                server, sender, alias, reader, body=f"{number}.{mail}", subject="s"
            )
    with record_registry_requests(server.fixture) as requests:
        page = (await _read(server, "check_mail", limit=50))["messages"]
    assert len(page) == 50
    assert {m["verification_status"] for m in page} == {"verified"}
    addresses = [path for _, path in requests if "/addresses/worker" in path]
    assert len(addresses) == 10, requests


@pytest.mark.asyncio
async def test_a_name_its_row_does_not_bear_is_not_the_senders(chat_server):
    """The signed address must be the one the message was accepted from."""
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, "address")
    await _mail(server, sender, "worker", reader, body="words in a mail", subject="s")
    [stored] = await server.db.fetch_all("SELECT * FROM {{tables.messages}}")
    rows = [dict(stored), dict(stored, from_address="acme.com/another")]
    own, another = await sender_readings(
        Request({"type": "http", "app": server.fixture.app}),
        server.fixture.infra,
        rows,
        kind=MessageKind.MAIL,
        own_did_keys=[reader.did_key],
    )
    assert own.status is SenderStatus.VERIFIED, own
    assert another.status is SenderStatus.IDENTITY_MISMATCH, another
    assert another.withheld


@pytest.mark.asyncio
async def test_a_thread_goes_on_whatever_its_last_writer_reads_as(chat_server):
    """The reading is for display: a reply is decided from the signed bytes."""
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, "address")
    conversation = await _mail(
        server, sender, "worker", reader, body="words in a mail", subject="s"
    )
    await _remove(server, sender)
    answered = await _read(
        server,
        "send_mail",
        conversation_id=conversation,
        body="an answer",
        plaintext=True,
    )
    assert "error" not in answered, answered


@pytest.mark.asyncio
async def test_a_sender_may_sign_its_own_key_as_its_name(chat_server):
    """An agent with no address that writes to an ID signs its key in the place
    of a name. The key is the sender, so the words are shown as theirs."""
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, "local")
    await _mail(server, sender, sender.did_key, reader, body="mail", subject="s")
    session = await _chat(server, sender, sender.did_key, reader, body="chat")
    for tool, (message, text) in (await _everywhere(server, sender, session)).items():
        assert message["verification_status"] == "verified", (tool, message)
        assert message["content_withheld"] is False, (tool, message)
        assert message[text], (tool, message)


@pytest.mark.asyncio
async def test_a_withheld_mail_says_how_to_list_it_again(chat_server):
    """check_mail marks what it lists as read, so the notice is said once."""
    server = chat_server
    reader = server.actors["pilot"]
    sender = await _sender(server, "local")
    await _mail(server, sender, "worker", reader, body="words", subject="s")
    await _remove(server, sender)
    [first] = (await _read(server, "check_mail"))["messages"]
    again = "To list it again, call check_mail with unread_only=false."
    assert first["sender_notice"] == f"{LEFT} {MISMATCH} {again}"
    assert (await _read(server, "check_mail"))["messages"] == []
    [listed] = (await _read(server, "check_mail", unread_only=False))["messages"]
    assert listed["message_id"] == first["message_id"]
    assert listed["sender_notice"] == f"{LEFT} {MISMATCH}"
