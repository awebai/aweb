"""The sender's address in an encrypted message must be the sender's own.

An encrypted envelope may name an address for its sender. The server takes it
only when it is the address it authenticated for that sender, the one the
signed plaintext check compares (docs/identity-messaging-contract.md). An
envelope may name none.
"""

from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

import pytest

from aweb.application_state import application_registry_client
from aweb.e2ee_messages import encrypt_e2ee_mail, generate_x25519_keypair
from awid.e2ee_keys import build_encryption_key_assertion
from awid.signing import canonical_json_bytes, sign_message
from chat_pair_support import _actor, _effects, _submission, route_pair
from messaging_actor_support import (
    admit_messaging_actor,
    admit_privacy_actor,
    messaging_actor_auth,
    privacy_actor,
    register_messaging_team,
)
from test_actl_fresh_chat import _post
from test_cli_human_reply import _cli
from test_mcp_chat_send_parity import chat_server
from test_mcp_mail_conversation_parity import mail_server
from test_replacement_announcement import _cli as _cli_apart
from test_e2ee_local_sender_read_trust import (
    TEAM,
    _request,
    _local_sender_mail,
    privacy_app,
    standing_pi_env,
)

__all__ = ["chat_server", "mail_server", "privacy_app", "route_pair"]

SECOND_TEAM = "second:second.test"


async def _publish_encryption_key(env, actor):
    _, public = generate_x25519_keypair()
    assertion = build_encryption_key_assertion(
        signing_key=actor.sk,
        identity_did=actor.did,
        identity_stable_id=actor.stable_id,
        encryption_public_key=public,
        custody="self",
        now=datetime.now(timezone.utc).replace(microsecond=0),
    )
    raw = json.dumps(assertion).encode()
    response = await env.client.put(
        "/v1/agents/me/encryption-key",
        content=raw,
        auth=messaging_actor_auth(actor.registered),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 200, response.text
    await application_registry_client(env.app.state).publish_encryption_key(
        actor.stable_id, assertion
    )
    return assertion


async def _send_encrypted_mail(env, name, own_key, bobs_key, address, cid=None):
    """An encrypted mail from ``name``, who has no address, to one of Bob's."""
    sender, bob = env.actors[name], env.actors["bob"]
    message_id, conversation_id = str(uuid4()), cid or str(uuid4())
    envelope = encrypt_e2ee_mail(
        sender=dict(
            did=sender.did,
            stable_id=sender.stable_id,
            team_id=TEAM,
            signing_key=sender.sk,
            encryption_key=own_key,
        ),
        recipients=[
            dict(
                address=address,
                did=bob.did,
                stable_id=bob.stable_id,
                encryption_key=bobs_key,
            )
        ],
        subject="To an address",
        body=f"to {address}",
        message_id=message_id,
        conversation_id=conversation_id,
        created_at=datetime.now(timezone.utc).replace(microsecond=0),
    )
    body = dict(
        to_did=bob.did,
        message_id=message_id,
        conversation_id=conversation_id,
        content_mode="encrypted_v2",
        message_version=2,
        encrypted_envelope=envelope,
    )
    sent = await _request(env, name, "POST", "/v1/messages", body)
    assert sent.status_code == 200, sent.text
    return message_id


async def _join_second_team(env, home, address, *, named_in_identity):
    """Bob's home acts in a second team, whose certificate selects ``address``."""
    bob = env.actors["bob"]
    if address and address != bob.address:
        domain, name = address.split("/", 1)
        controller = await env.registry.ensure_namespace(domain=domain)
        await application_registry_client(env.app.state).register_address(
            domain, name, bob.stable_id, controller, current_did_key=bob.did
        )
    await register_messaging_team(env, team_id=SECOND_TEAM)
    member = privacy_actor(
        await admit_messaging_actor(
            env,
            alias="bob",
            team_id=SECOND_TEAM,
            existing_identity=replace(bob.registered, address=address),
        )
    )
    cert_path = "team-certs/second__second.test.pem"
    (home / cert_path).write_bytes(base64.b64decode(member.certificate))
    (home / cert_path).chmod(0o600)
    membership = {"team_id": SECOND_TEAM, "alias": "bob", "cert_path": cert_path}
    (home / "teams.yaml").write_text(
        json.dumps({"active_team": SECOND_TEAM, "memberships": [membership]})
    )
    workspace = json.loads((home / "workspace.yaml").read_text())
    workspace["memberships"] = [{**membership, "workspace_id": str(member.workspace)}]
    (home / "workspace.yaml").write_text(json.dumps(workspace))
    identity = json.loads((home / "identity.yaml").read_text())
    identity["address"] = named_in_identity
    (home / "identity.yaml").write_text(json.dumps(identity))


# How the sender is set up: its global address (none for a local identity), the
# address its second team's certificate selects, and the one its home names.
SENDERS = {
    "local": None,
    "address": None,
    "no-address": ("", ""),
    "second-address": ("example.test/bob-two", "example.test/bob"),
    "home-names-an-address-the-certificate-does-not": ("", "example.test/bob"),
}


@pytest.mark.usefixtures("source_cli_binary", "source_aweb_binary")
@pytest.mark.asyncio
@pytest.mark.parametrize("encrypted", [False, True], ids=["plain", "encrypted"])
@pytest.mark.parametrize("kind", ["mail", "chat"])
@pytest.mark.parametrize(
    "client,sender,grant",
    [
        *((client, sender, False) for client in ("aw", "aweb") for sender in SENDERS),
        ("aw", "local", True),
        ("aw", "address", True),
    ],
)
async def test_clients_send_with_their_own_address(
    privacy_app, tmp_path, client, sender, grant, kind, encrypted
):
    env = privacy_app
    async with _local_sender_mail(
        env, tmp_path, sender != "local", grant, False, standing=client == "aweb"
    ) as (_, _, binary, command_dir, command_env, _):
        carol = await admit_privacy_actor(
            env,
            "carol",
            address="example.test/carol-global",
            member_alias="carol-global",
            new_identity=True,
        )
        await _publish_encryption_key(env, carol)
        if SENDERS[sender] is not None:
            address, named = SENDERS[sender]
            await _join_second_team(
                env, tmp_path / ".aw", address, named_in_identity=named
            )
        options = ()
        if client == "aweb":
            command_env = standing_pi_env(command_env, tmp_path / "standing-seat")
            binary = Path(command_env["AWEB_STANDING_CLIENT"])
            options = ("--identity-home", command_env["AWEB_STANDING_IDENTITY_HOME"])
        command = (
            ("mail", "send", "--to-address", carol.address)
            + ("--subject", "Sender address", "--body", "from bob")
            if kind == "mail"
            else ("chat", "send-and-leave", carol.address, "from bob")
            + ("--start-conversation",)
        )
        mode = "--e2ee" if encrypted else "--plaintext"
        send = _cli(
            binary, command_dir, command_env, *options, *command, mode, "--json"
        )
        # Where the certificate names no address, aw names its home's, or in
        # plaintext the one it derives from its team.
        if client == "aw" and (
            sender == "home-names-an-address-the-certificate-does-not"
            or (sender == "no-address" and not encrypted)
        ):
            refusal = "update aweb" if encrypted else "signed_payload from must match"
            with pytest.raises(AssertionError, match=refusal):
                await send
            return
        await send
        table = f"{{{{tables.{'messages' if kind == 'mail' else 'chat_messages'}}}}}"
        row = await env.db.fetch_one(
            f"SELECT content_mode, encrypted_envelope FROM {table} "
            "WHERE from_did = ANY($1::text[])",
            [env.actors["bob"].did, env.actors["bob"].stable_id],
        )
    assert (row["content_mode"] == "encrypted_v2") is encrypted
    if encrypted:
        names = json.loads(row["encrypted_envelope"])["from"].get("address") or ""
        own = {"address": "example.test/bob", "second-address": "example.test/bob-two"}
        assert names == own.get(sender, "")


def _encrypted(writer, reader, kind, continuation=None):
    submission = _submission(
        writer, reader, kind, encrypted=True, continuation=continuation
    )
    payload = submission[1]
    if "to_addresses" in payload and not reader.address:
        payload["to_dids"] = payload.pop("to_addresses")
    return submission


@pytest.mark.asyncio
@pytest.mark.parametrize("continuation", [False, True], ids=["new", "continued"])
@pytest.mark.parametrize(
    "sender,target",
    [
        ("local", "same-server"),
        ("global", "same-server"),
        ("without-an-address", "same-server"),
        # A local identity makes no first contact on another server.
        ("global", "other-server"),
    ],
)
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_another_address_in_the_envelope_is_refused(
    route_pair, kind, target, sender, continuation
):
    pair = route_pair
    writer = pair.source.global_actor if sender == "global" else pair.source.local
    if sender == "without-an-address":
        writer = await _actor(
            pair.source, "unaddressed", global_identity=True, addressed=False
        )
    if target == "other-server":
        reader = pair.target.global_actor
    else:
        reader = pair.source.local if sender == "global" else pair.source.global_actor
    cid = None
    if continuation:
        opening = _encrypted(writer, reader, kind)
        first, thread = await _post(writer, opening), opening[2]
        assert first.status_code == 200, first.text
        cid = str(thread.cid)
    colleague = await _actor(pair.source, "colleague", global_identity=True)
    before = await _effects(pair.source), await _effects(pair.target)
    own = writer.address
    writer.address = colleague.address
    try:
        submission = _encrypted(writer, reader, kind, cid)
    finally:
        writer.address = own
    response = await _post(writer, submission)
    assert response.status_code == 422, response.text
    assert response.headers["X-AWEB-Error-Code"] == "sender_address_mismatch"
    assert (await _effects(pair.source), await _effects(pair.target)) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["acme.com/bob", "pilot"], ids=["bobs", "alias"])
async def test_the_hosted_chat_tool_refuses_another_address(chat_server, address):
    """The sender's own alias is a name, and no address either."""
    server = chat_server
    sent = await server.mcp_chat("pilot", to="acme.com/bob", message="mine")
    assert "error" not in sent, sent
    stored = "SELECT count(*) FROM {{tables.chat_messages}}"
    assert await server.db.fetch_value(stored) == 1
    server.custody["pilot"]["address"] = address
    refused = await server.mcp_chat("pilot", to="acme.com/bob", message="not mine")
    assert "update aweb" in refused["error"], refused
    assert await server.db.fetch_value(stored) == 1


@pytest.mark.asyncio
async def test_the_hosted_chat_tool_takes_an_envelope_without_an_address(chat_server):
    server = chat_server
    server.custody["pilot"].pop("address", None)
    sent = await server.mcp_chat("pilot", to="acme.com/bob", message="mine")
    assert "error" not in sent, sent
    stored = await server.db.fetch_one("SELECT * FROM {{tables.chat_messages}}")
    assert not json.loads(stored["encrypted_envelope"])["from"].get("address")


def _encrypted_under(writer, reader, kind, stable_id, continuation=None):
    """An envelope of a sender without an ID that names ``stable_id``."""
    own = writer.stable, writer.encryption_key
    writer.stable = stable_id
    writer.encryption_key = build_encryption_key_assertion(
        signing_key=writer.sk,
        identity_did=writer.did,
        identity_stable_id=stable_id,
        encryption_public_key=generate_x25519_keypair()[1],
        custody="self",
        now=datetime.now(timezone.utc).replace(microsecond=0),
    )
    try:
        submission = _encrypted(writer, reader, kind, continuation)
    finally:
        writer.stable, writer.encryption_key = own
    envelope = submission[1]["encrypted_envelope"]
    envelope.pop("sender_encryption_key", None)
    envelope["signature"] = sign_message(
        writer.sk,
        canonical_json_bytes({k: v for k, v in envelope.items() if k != "signature"}),
    )
    return submission


@pytest.mark.asyncio
@pytest.mark.parametrize("continuation", [False, True], ids=["new", "continued"])
@pytest.mark.parametrize("address", ["no-address", "the-colleagues-address"])
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_sender_without_an_id_names_none(
    route_pair, kind, address, continuation
):
    node = route_pair.source
    writer, reader = node.local, node.global_actor
    cid = None
    if continuation:
        opening = _encrypted(writer, reader, kind)
        first = await _post(writer, opening)
        assert first.status_code == 200, first.text
        cid = str(opening[2].cid)
    colleague = await _actor(node, "colleague", global_identity=True)
    before = await _effects(node)
    if address == "the-colleagues-address":
        writer.address = colleague.address
    try:
        submission = _encrypted_under(writer, reader, kind, colleague.stable, cid)
    finally:
        writer.address = ""
    response = await _post(writer, submission)
    assert response.status_code == 422, response.text
    assert "sender stable id mismatch" in response.text
    assert await _effects(node) == before


@pytest.mark.asyncio
async def test_the_hosted_mail_tool_refuses_another_address(mail_server):
    server = mail_server
    sent = await server.mcp_mail(to="acme.com/human")
    assert "error" not in sent, sent
    stored = "SELECT count(*) FROM {{tables.messages}}"
    assert await server.db.fetch_value(stored) == 1
    server.custody.sender_address = "acme.com/human"
    refused = await server.mcp_mail(to="acme.com/human")
    assert "update aweb" in refused["error"], refused
    assert await server.db.fetch_value(stored) == 1


@pytest.mark.usefixtures("source_cli_binary", "source_aweb_binary")
@pytest.mark.asyncio
async def test_one_home_opens_mail_to_each_of_its_addresses(privacy_app, tmp_path):
    env = privacy_app
    async with _local_sender_mail(
        env, tmp_path, True, False, False, standing=True
    ) as context:
        command_env = context[4]
        await _join_second_team(
            env,
            tmp_path / ".aw",
            "example.test/bob-two",
            named_in_identity="example.test/bob",
        )
        command_env = standing_pi_env(command_env, tmp_path / "standing-seat")
        home = command_env["AWEB_STANDING_IDENTITY_HOME"]
        alice = env.actors["alice"]
        keyring = json.loads((Path(home) / "encryption.yaml").read_text())
        key = Path(home) / keyring["keys"][0]["assertion_path"]
        for address in ("example.test/bob", "example.test/bob-two"):
            message_id = await _send_encrypted_mail(
                env,
                "alice",
                build_encryption_key_assertion(
                    signing_key=alice.sk,
                    identity_did=alice.did,
                    identity_stable_id=None,
                    encryption_public_key=generate_x25519_keypair()[1],
                    custody="self",
                    now=datetime.now(timezone.utc).replace(microsecond=0),
                ),
                json.loads(key.read_text()),
                address,
            )
            shown = await _cli(
                command_env["AWEB_STANDING_CLIENT"],
                context[3],
                command_env,
                *("--identity-home", home, "mail", "show"),
                *("--message-id", message_id, "--json"),
            )
            assert [m["body"] for m in shown["messages"]] == [f"to {address}"], shown


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target,continuation",
    [("same-server", False), ("same-server", True), ("other-server", False)],
    ids=["new", "continued", "other-server"],
)
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_sender_without_an_address_names_none(
    route_pair, kind, target, continuation
):
    pair = route_pair
    writer = await _actor(
        pair.source, "unaddressed", global_identity=True, addressed=False
    )
    node = pair.source if target == "same-server" else pair.target
    submission = _encrypted(writer, node.global_actor, kind)
    if target == "other-server":
        # First contact with another server needs an address, encrypted or not
        # (docs/federation-error-reference.md).
        response = await _post(writer, submission)
        assert "sender_address_required" in response.text
        return
    if continuation:
        opened = await _post(writer, submission)
        assert opened.status_code == 200, opened.text
        cid = str(submission[2].cid)
        submission = _encrypted(writer, node.global_actor, kind, cid)
    assert not submission[1]["encrypted_envelope"]["from"].get("address")
    response = await _post(writer, submission)
    assert response.status_code == 200, response.text


@pytest.mark.usefixtures("source_cli_binary", "source_aweb_binary")
@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["", "example.test/bob-two", "example.test/bob"])
async def test_a_continued_mail_is_never_sent_to_its_own_sender(
    privacy_app, tmp_path, address
):
    """Carol, who has no address, writes to Bob's. He answers in her team, whose
    members his client confirms: sealed with her key, to her. Or in another
    team, whose certificate names another of his addresses, or none: his client
    cannot confirm her, now or later, so the encrypted answer is refused, and
    the plaintext one is hers."""
    env = privacy_app
    async with _local_sender_mail(
        env, tmp_path, True, False, False, standing=True
    ) as context:
        carol = await admit_privacy_actor(
            env, "carol", member_alias="carol-reader", address="", new_identity=True
        )
        own_key = await _publish_encryption_key(env, carol)
        if address != "example.test/bob":
            await _join_second_team(
                env, tmp_path / ".aw", address, named_in_identity="example.test/bob"
            )
        command_env = standing_pi_env(context[4], tmp_path / "standing-seat")
        home = command_env["AWEB_STANDING_IDENTITY_HOME"]
        keyring = json.loads((Path(home) / "encryption.yaml").read_text())
        key = Path(home) / keyring["keys"][0]["assertion_path"]
        conversation_id = str(uuid4())
        await _send_encrypted_mail(
            env,
            "carol",
            own_key,
            json.loads(key.read_text()),
            "example.test/bob",
            conversation_id,
        )
        answer = (
            command_env["AWEB_STANDING_CLIENT"],
            context[3],
            command_env,
            *("--identity-home", home, "mail", "send"),
            *("--conversation-id", conversation_id, "--body", "to carol", "--json"),
        )
        confirmed = address == "example.test/bob"
        if confirmed:
            sent = await _cli_apart(*answer)
            row = await env.db.fetch_one(
                "SELECT to_did, encrypted_envelope FROM {{tables.messages}}"
                " WHERE message_id = $1",
                sent["message_id"],
            )
            assert row["to_did"] == carol.stable_id
            [recipient] = json.loads(row["encrypted_envelope"])["recipients"]
            assert (
                recipient["did"],
                recipient["stable_id"],
                recipient["encryption_key_id"],
            ) == (carol.did, carol.stable_id, own_key["encryption_key_id"])
        else:
            with pytest.raises(AssertionError, match="has no address") as refused:
                await _cli_apart(*answer)
            assert "sender_not_confirmed" in str(refused.value)
        count = await env.db.fetch_value(
            "SELECT count(*) FROM {{tables.messages}} WHERE conversation_id = $1",
            conversation_id,
        )
        assert count == (2 if confirmed else 1)  # Carol's own, and Bob's to her
        sent = await _cli_apart(*answer, "--plaintext")
        row = await env.db.fetch_one(
            "SELECT to_did FROM {{tables.messages}} WHERE message_id = $1",
            sent["message_id"],
        )
    assert row["to_did"] == carol.stable_id


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_a_local_member_with_an_id_names_it(route_pair, kind):
    node = route_pair.source
    writer = await _actor(
        node, "registered", global_identity=True, addressed=False, scope="local"
    )
    submission = _encrypted(writer, node.global_actor, kind)
    named = submission[1]["encrypted_envelope"]["from"]
    assert named["stable_id"] == writer.stable
    response = await _post(writer, submission)
    assert response.status_code == 200, response.text
