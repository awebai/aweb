"""A member that replaces its own key is the same member when it connects.

docs/aweb-sot.md, "Certificate reissuance": under the same verified did:aw and
the same name the row takes the new key and certificate and keeps its agent ID,
chats and workspace. Real server, registry and `aw`.
"""

import asyncio
import base64
from datetime import datetime, timezone
import json
from uuid import uuid4

from nacl.signing import SigningKey
import pytest

from awid.identity_observation import IdentityKind
from aweb.routes import connect as connect_routes
from aweb.application_state import application_registry_client
from aweb.e2ee_messages import encrypt_e2ee_message, generate_x25519_keypair
from awid.did import did_from_public_key
from awid.e2ee_keys import build_encryption_key_assertion
from awid.team_certificate import issue_team_certificate
from messaging_actor_support import (
    admit_messaging_actor,
    admit_privacy_actor,
    privacy_actor,
    register_messaging_team,
    set_messaging_inbound_mode,
)
from request_signing import team_auth
from test_cli_human_reply import _cli
from test_dashboard_privacy import TEAM
from test_mail_changes_before_cutover import _mint
from test_member_team_key import _use_grant
from test_e2ee_local_sender_read_trust import _local_sender_mail, privacy_app

__all__ = ["privacy_app"]

SECOND = "second:second.test"


async def _certificate(
    env, team_id, *, did_key, did_aw, address, alias="bob", revoke=None, encoded=False
):
    """The team's new certificate for bob; it revokes the one he had."""
    registry = application_registry_client(env.app.state)
    team, domain = team_id.split(":", 1)
    if revoke is not None:
        await registry.revoke_team_certificate(
            domain,
            team,
            team_controller_signing_key=env.team_sk,
            certificate_id=json.loads(base64.b64decode(revoke))["certificate_id"],
        )
    member = dict(
        member_did_key=did_key,
        alias=alias,
        identity_scope="global",
        member_did_aw=did_aw,
        member_address=address,
    )
    fields, certificate = issue_team_certificate(
        team_id=team_id,
        team_signing_key=env.team_sk,
        certificate_id=str(uuid4()),
        **member,
    )
    await registry.register_team_certificate(
        domain,
        team,
        team_controller_signing_key=env.team_sk,
        certificate_id=fields["certificate_id"],
        certificate=certificate,
        **member,
    )
    return certificate if encoded else fields["certificate_id"]


async def _place(env, team_id):
    """What bob has in the team: his row, workspace and chats."""
    agents = await env.db.fetch_all(
        "SELECT agent_id, did_key, did_aw, status FROM {{tables.agents}} "
        "WHERE team_id=$1 AND alias='bob' AND deleted_at IS NULL",
        team_id,
    )
    assert len(agents) == 1
    agent = agents[0]
    workspaces = await env.db.fetch_all(
        "SELECT workspace_id, agent_id FROM {{tables.workspaces}} "
        "WHERE team_id=$1 AND alias='bob' AND deleted_at IS NULL",
        team_id,
    )
    chats = await env.db.fetch_all(
        "SELECT session_id, did, agent_id FROM {{tables.chat_participants}} "
        "WHERE did=$1 ORDER BY session_id",
        agent["did_aw"],
    )
    return agent["did_key"], (
        agent["agent_id"],
        agent["status"],
        [tuple(row.values()) for row in map(dict, workspaces)],
        [tuple(row.values()) for row in map(dict, chats)],
    )


@pytest.mark.usefixtures("source_cli_binary")
@pytest.mark.asyncio
async def test_a_member_keeps_its_place_in_each_team(privacy_app, tmp_path):
    env = privacy_app
    async with _local_sender_mail(env, tmp_path, True, False, False) as context:
        binary, cwd, child = context[2], context[3], dict(context[4])
        child.pop("AWEB_IDENTITY_HOME")

        async def aw(*args):
            return await _cli(binary, cwd, child, *args, "--json")

        bob = env.actors["bob"]
        await register_messaging_team(env, team_id=SECOND)
        second = privacy_actor(
            await admit_messaging_actor(
                env, alias="bob", team_id=SECOND, existing_identity=bob.registered
            )
        )
        chat = await aw(
            "chat", "send-and-leave", "alice", "before", "--start-conversation"
        )
        old_key, place = await _place(env, TEAM)
        _, second_place = await _place(env, SECOND)
        assert place[2] and place[3]

        rotated = await aw("id", "rotate-key")
        assert rotated["old_did"] == old_key
        renewed = {
            team_id: await _certificate(
                env,
                team_id,
                did_key=rotated["new_did"],
                did_aw=bob.stable_id,
                address=bob.address,
                revoke=certificate,
            )
            for team_id, certificate in (
                (TEAM, bob.certificate),
                (SECOND, second.certificate),
            )
        }
        for team_id, expected in ((TEAM, place), (SECOND, second_place)):
            team, domain = team_id.split(":", 1)
            await _cli_text(
                binary,
                cwd,
                child,
                *("id", "team", "fetch-cert", "--namespace", domain),
                *("--team", team, "--cert-id", renewed[team_id], "--force"),
                *("--registry", context[5].url),
            )
            await _cli_text(binary, cwd, child, "id", "team", "switch", team_id)
            await _cli_text(
                binary, cwd, child, "init", "--url", str(env.client.base_url)
            )
            key, kept = await _place(env, team_id)
            assert key == rotated["new_did"]
            assert kept == expected

        await _cli_text(binary, cwd, child, "id", "team", "switch", TEAM)
        await aw("chat", "send", "--session-id", chat["session_id"], "--body", "after")
        await aw("mail", "send", "--to", "alice", "--subject", "s", "--body", "after")
        said = await env.db.fetch_all(
            "SELECT body FROM {{tables.chat_messages}} WHERE session_id=$1 "
            "ORDER BY created_at",
            chat["session_id"],
        )
        assert [row["body"] for row in said] == ["before", "after"]


async def _cli_text(binary, cwd, env, *args):
    """A command whose answer is text."""
    try:
        return await _cli(binary, cwd, env, *args)
    except json.JSONDecodeError:
        return None


class _Member:
    """Bob by HTTP: his keys, and a certificate for each."""

    def __init__(self, env, actor):
        self.env, self.actor = env, actor
        new = SigningKey.generate()
        self.old = (actor.sk, actor.did, actor.certificate)
        self.new = (bytes(new), did_from_public_key(bytes(new.verify_key)), None)

    async def replace_key(self, *, alias="bob-r"):
        registry = application_registry_client(self.env.app.state)
        await registry.rotate_key(
            self.actor.stable_id, self.new[1], self.old[0], self.new[0]
        )
        certificate = await _certificate(
            self.env,
            TEAM,
            did_key=self.new[1],
            did_aw=self.actor.stable_id,
            address=self.actor.address,
            alias=alias,
            revoke=self.old[2],
            encoded=True,
        )
        self.new = (*self.new[:2], certificate)

    async def connect(self, credential):
        return await self.request(credential, "POST", "/v1/connect", {})

    async def request(self, credential, method, path, body=None):
        key, did, certificate = credential
        return await self.env.client.request(
            method,
            path,
            content=b"" if body is None else json.dumps(body).encode(),
            auth=team_auth(key, did, TEAM, certificate),
            headers={"Content-Type": "application/json"},
        )


@pytest.fixture
def bobs(privacy_app):
    async def admit(**fields):
        actor = await admit_privacy_actor(
            privacy_app, "bob", member_alias="bob-r", new_identity=True, **fields
        )
        return _Member(privacy_app, actor)

    return admit


@pytest.mark.asyncio
async def test_what_the_old_key_had_ends_with_it(privacy_app, bobs):
    env = privacy_app
    bob = await bobs(address="example.test/bob-r")
    assertion = _assertion(*bob.old[:2], bob.actor.stable_id)
    published = await bob.request(
        bob.old, "PUT", "/v1/agents/me/encryption-key", assertion
    )
    assert published.status_code == 200, published.text
    lease = {"session_id": "old", "session_key": "k" * 43, "ttl_seconds": 3600}
    held = await bob.request(bob.old, "POST", "/v1/session-leases", lease)
    assert held.status_code == 200, held.text
    grant_id, session_key, session_did = await _mint(env, bob.actor, ["mail.read"])
    grant = (session_key, session_did, grant_id)
    assert (await _use_grant(env, grant)).status_code == 200

    async def encryption_key():
        alice = env.actors["alice"]
        listed = await env.client.get(
            "/v1/agents", auth=team_auth(alice.sk, alice.did, TEAM, alice.certificate)
        )
        assert listed.status_code == 200, listed.text
        found = next(a for a in listed.json()["agents"] if a["alias"] == "bob-r")
        return found.get("encryption_key")

    assert await encryption_key()

    await bob.replace_key()
    before = await bob.connect(bob.old)
    assert before.status_code in (401, 403), before.text
    connected = await bob.connect(bob.new)
    assert connected.status_code == 200, connected.text
    assert connected.json()["agent_id"] == str(bob.actor.id)
    assert connected.json()["workspace_id"] == str(bob.actor.workspace)

    after = await bob.connect(bob.old)
    assert after.status_code in (401, 403), after.text
    for path in ("/v1/messages/inbox", "/v1/chat/pending"):
        assert (await bob.request(bob.new, "GET", path)).status_code == 200
        refused = await bob.request(bob.old, "GET", path)
        assert refused.status_code in (401, 403), refused.text
    ended = await _use_grant(env, grant)
    assert ended.status_code == 403, ended.text
    assert "Ask the issuer for a new grant" in ended.json()["detail"]
    lease = {"session_id": "new", "session_key": "n" * 43, "ttl_seconds": 3600}
    taken = await bob.request(bob.new, "POST", "/v1/session-leases", lease)
    assert taken.status_code == 200, taken.text
    assert not await encryption_key()


@pytest.mark.asyncio
@pytest.mark.parametrize("newcomer", ["another-id", "no-id"])
async def test_nobody_else_takes_the_place(privacy_app, bobs, newcomer):
    env = privacy_app
    bob = await bobs(address="example.test/bob-r")
    await application_registry_client(env.app.state).revoke_team_certificate(
        *TEAM.split(":", 1)[::-1],
        team_controller_signing_key=env.team_sk,
        certificate_id=json.loads(base64.b64decode(bob.old[2]))["certificate_id"],
    )
    other = await admit_messaging_actor(
        env, alias="bob-r", team_id=TEAM, local=newcomer == "no-id"
    )
    assert other.agent_id != str(bob.actor.id)
    assert other.workspace_id != str(bob.actor.workspace)


@pytest.mark.asyncio
async def test_a_claimed_id_is_not_enough(privacy_app, bobs):
    """The certificate names Bob's ID; the registry gives it another key."""
    env = privacy_app
    bob = await bobs(address="example.test/bob-r")
    stranger = SigningKey.generate()
    did = did_from_public_key(bytes(stranger.verify_key))
    certificate = await _certificate(
        env,
        TEAM,
        did_key=did,
        did_aw=bob.actor.stable_id,
        address="",
        alias="bob-r",
        revoke=bob.old[2],
        encoded=True,
    )
    refused = await bob.connect((bytes(stranger), did, certificate))
    assert refused.status_code == 403, refused.text
    row = await env.db.fetch_one(
        "SELECT did_key, status FROM {{tables.agents}} WHERE agent_id=$1", bob.actor.id
    )
    assert (row["did_key"], row["status"]) == (bob.old[1], "active")


@pytest.mark.asyncio
async def test_one_member_has_one_row_in_a_team(privacy_app, bobs):
    env = privacy_app
    bob = await bobs(address="")
    await bob.replace_key(alias="robert")
    refused = await bob.connect(bob.new)
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    assert detail["code"] == "alias_mismatch"
    assert bob.actor.stable_id in detail["message"] and "'bob-r'" in detail["message"]
    rows = await env.db.fetch_all(
        "SELECT did_key FROM {{tables.agents}} WHERE did_aw=$1 AND deleted_at IS NULL",
        bob.actor.stable_id,
    )
    assert [row["did_key"] for row in rows] == [bob.old[1]]


@pytest.mark.asyncio
async def test_a_member_taken_in_again_has_its_place(privacy_app, bobs):
    """Removed, and later admitted again with a new key, as with the same key."""
    env = privacy_app
    bob = await bobs(address="example.test/bob-r")
    await application_registry_client(env.app.state).revoke_team_certificate(
        *TEAM.split(":", 1)[::-1],
        team_controller_signing_key=env.team_sk,
        certificate_id=json.loads(base64.b64decode(bob.old[2]))["certificate_id"],
    )
    again = await _certificate(
        env,
        TEAM,
        did_key=bob.old[1],
        did_aw=bob.actor.stable_id,
        address=bob.actor.address,
        alias="bob-r",
        encoded=True,
    )
    bob.old = (*bob.old[:2], again)
    same_key = await bob.connect(bob.old)
    assert same_key.json()["agent_id"] == str(bob.actor.id)
    await bob.replace_key()
    new_key = await bob.connect(bob.new)
    assert new_key.json()["agent_id"] == str(bob.actor.id)


def _assertion(key, did, stable_id):
    return build_encryption_key_assertion(
        signing_key=key,
        identity_did=did,
        identity_stable_id=stable_id or None,
        encryption_public_key=generate_x25519_keypair()[1],
        custody="self",
        now=datetime.now(timezone.utc).replace(microsecond=0),
    )


async def _write_to(bob, kind, *, sealed_to=None, conversation=None):
    """Alice, a local teammate, writes to Bob, or goes on in a conversation;
    sealed to one of his keys, or in plaintext."""
    env = bob.env
    alice = env.actors["alice"]
    message_id, conversation_id = str(uuid4()), conversation or str(uuid4())
    now = datetime.now(timezone.utc).replace(microsecond=0)
    body = {"subject": "s", "body": "to bob"} if kind == "mail" else {}
    if kind == "chat":
        body["body" if conversation else "message"] = "to bob"
    if sealed_to is not None:
        key, did, _ = sealed_to
        body = {
            **({"body": ""} if kind == "mail" or conversation else {"message": ""}),
            "message_id": message_id,
            "content_mode": "encrypted_v2",
            "message_version": 2,
            "encrypted_envelope": encrypt_e2ee_message(
                kind=kind,
                sender=dict(
                    did=alice.did,
                    team_id=TEAM,
                    signing_key=alice.sk,
                    encryption_key=_assertion(alice.sk, alice.did, ""),
                ),
                recipients=[
                    dict(
                        did=did,
                        stable_id=bob.actor.stable_id,
                        address=bob.actor.address,
                        encryption_key=_assertion(key, did, bob.actor.stable_id),
                    )
                ],
                subject="s" if kind == "mail" else "",
                body="to bob",
                message_id=message_id,
                conversation_id=conversation_id,
                created_at=now,
            ),
        }
        if kind == "chat":
            body["timestamp"] = now.isoformat()
    path = "/v1/messages"
    if kind == "mail":
        body["conversation_id"] = conversation_id
        if conversation is None:
            body["to_alias"] = "bob-r"
    elif conversation:
        path = f"/v1/chat/sessions/{conversation}/messages"
    else:
        path = "/v1/chat/sessions"
        body.update(to_aliases=["bob-r"], session_id=conversation_id)
    response = await env.client.post(
        path,
        content=json.dumps(body).encode(),
        auth=team_auth(alice.sk, alice.did, TEAM, alice.certificate),
        headers={"Content-Type": "application/json"},
    )
    return response, conversation_id


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "chat"])
async def test_the_others_write_to_the_member_under_its_new_key(
    privacy_app, bobs, kind
):
    """Somebody who had written to Bob before goes on, in plaintext and sealed."""
    bob = await bobs(address="example.test/bob-r")
    opened, plain = await _write_to(bob, kind)
    assert opened.status_code == 200, opened.text
    # Two agents have one chat, and any number of mail threads.
    opened, sealed = await _write_to(
        bob, kind, sealed_to=bob.old, conversation=plain if kind == "chat" else None
    )
    assert opened.status_code == 200, opened.text

    await bob.replace_key()
    assert (await bob.connect(bob.new)).status_code == 200

    threads = (None, plain, sealed) if kind == "mail" else (plain,)
    for conversation in threads:
        taken, _ = await _write_to(
            bob, kind, sealed_to=bob.new, conversation=conversation
        )
        assert taken.status_code == 200, taken.text
        refused, _ = await _write_to(
            bob, kind, sealed_to=bob.old, conversation=conversation
        )
        assert refused.status_code == 422, refused.text
        assert "recipient did mismatch" in refused.text
    for conversation in threads[:2]:
        taken, _ = await _write_to(bob, kind, conversation=conversation)
        assert taken.status_code == 200, taken.text

    # Bob reads all of the old conversation, from before and after.
    path = (
        f"/v1/messages/conversations/{plain}"
        if kind == "mail"
        else f"/v1/chat/sessions/{plain}/messages"
    )
    read = await bob.request(bob.new, "GET", path)
    assert read.status_code == 200, read.text
    assert len(read.json()["messages"]) == (3 if kind == "mail" else 4)


@pytest.mark.asyncio
async def test_the_old_and_the_new_key_connect_at_once(privacy_app, bobs):
    env = privacy_app
    bob = await bobs(address="example.test/bob-r")
    await bob.replace_key()
    answers = await asyncio.gather(
        *(bob.connect(key) for key in (bob.old, bob.new) * 3)
    )
    assert {a.status_code for a in answers[1::2]} == {200}, [a.text for a in answers]
    assert all(a.status_code in (401, 403) for a in answers[::2])
    rows = await env.db.fetch_all(
        "SELECT agent_id, did_key FROM {{tables.agents}} "
        "WHERE did_aw=$1 AND deleted_at IS NULL",
        bob.actor.stable_id,
    )
    assert [tuple(row.values()) for row in map(dict, rows)] == [
        (bob.actor.id, bob.new[1])
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["old", "another-new"])
async def test_a_connect_that_asked_before_does_not_take_the_place_back(
    privacy_app, bobs, monkeypatch, first
):
    """A connect waits after its registry answer; a newer key connects."""
    env = privacy_app
    bob = await bobs(address="example.test/bob-r")
    if first == "another-new":
        # Two new keys, one after the other: the earlier one is the late one.
        await bob.replace_key()
    late = bob.old if first == "old" else bob.new
    asked, go_on = asyncio.Event(), asyncio.Event()
    connect_agent = connect_routes.connect_agent

    async def waiting(**fields):
        if fields["cert_info"]["did_key"] == late[1]:
            asked.set()
            await go_on.wait()
        return await connect_agent(**fields)

    monkeypatch.setattr(connect_routes, "connect_agent", waiting)
    waits = asyncio.create_task(bob.connect(late))
    await asked.wait()
    if first == "another-new":
        newest = SigningKey.generate()
        old, bob.old = bob.old, bob.new
        bob.new = (bytes(newest), did_from_public_key(bytes(newest.verify_key)), None)
        assert old != bob.old
    await bob.replace_key()
    newer = await bob.connect(bob.new)
    assert newer.status_code == 200, newer.text
    go_on.set()
    refused = await waits
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "member_key_changed"
    row = await env.db.fetch_one(
        "SELECT did_key FROM {{tables.agents}} WHERE agent_id=$1", bob.actor.id
    )
    assert row["did_key"] == bob.new[1]
    assert (await bob.connect(bob.new)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("teams", [(TEAM,), (TEAM, SECOND)], ids=["one", "two"])
async def test_a_persons_choice_who_may_write_stays(privacy_app, bobs, teams):
    env = privacy_app
    bob = await bobs(address="example.test/bob-r", kind=IdentityKind.HUMAN)
    old = {TEAM: bob.old[2]}
    for team_id in teams[1:]:
        await register_messaging_team(env, team_id=team_id)
        member = await admit_messaging_actor(
            env,
            alias="bob-r",
            team_id=team_id,
            existing_identity=bob.actor.registered,
        )
        old[team_id] = member.certificate
    await set_messaging_inbound_mode(env, bob.actor.registered, "open")
    await bob.replace_key()
    for team_id in teams:
        certificate = bob.new[2]
        if team_id != TEAM:
            certificate = await _certificate(
                env,
                team_id,
                did_key=bob.new[1],
                did_aw=bob.actor.stable_id,
                address=bob.actor.address,
                alias="bob-r",
                revoke=old[team_id],
                encoded=True,
            )
        connected = await env.client.post(
            "/v1/connect",
            content=b"{}",
            auth=team_auth(*bob.new[:2], team_id, certificate),
            headers={"Content-Type": "application/json"},
        )
        assert connected.status_code == 200, connected.text
        assert connected.json()["agent_type"] == "human"
        rows = await env.db.fetch_all(
            "SELECT inbound_mode FROM {{tables.agents}} "
            "WHERE did_aw=$1 AND deleted_at IS NULL",
            bob.actor.stable_id,
        )
        assert [row["inbound_mode"] for row in rows] == ["open"] * len(teams)
