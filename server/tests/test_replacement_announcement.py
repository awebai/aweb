"""A replaced ID's service carries its controller's replacement announcement.

docs/id-certificates.md:627-637: a person who loses their key gets a
replacement ID; the address controller reassigns the address and the
replacement is announced. docs/trust-model.md, "Identity Key Loss": the
namespace controller signs the announcement, and a recipient tells it from a
rotation. The receiver's client already verifies a `replacement_announcement`
on a message (cli/go/awid/client.go verifyReplacementAnnouncement, tested in
cli/go/aweb/awid/client_address_takeover_repro_test.go); the server keeps the
announcement for the address and returns it on messages from the new key.

Real aweb app, registry and Postgres; the real aw CLI signs and sends. The
receiver reads over HTTP: the client takes the controller from the namespace's
_awid TXT record, which this harness has no DNS for, so the client's own
verdict is the gate's to show.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key
from awid.signing import canonical_json_bytes, sign_message, verify_did_key_signature
from aweb.application_state import application_registry_client
from messaging_actor_support import (
    RegisteredMessagingActor,
    admit_messaging_actor,
    admit_privacy_actor,
    archive_messaging_actor,
    messaging_actor_auth,
)
from test_addressless_sender_cli import _registry_http
from test_cli_human_reply import _pem
import test_dashboard_privacy
from test_dashboard_privacy import TEAM

privacy_app = test_dashboard_privacy.cloned_privacy_app

DOMAIN = "replaced.test"
SENDER = f"{DOMAIN}/person"
RECEIVER = f"{DOMAIN}/contact"


def _home(env, root: Path, actor, now) -> Path:
    """A global member's identity home, as `aw init` leaves it."""
    home = root / ".aw"
    home.mkdir(parents=True, mode=0o700)
    (home / "identity.yaml").write_text(
        json.dumps(
            {
                "did": actor.did_key,
                "stable_id": actor.stable_id,
                "address": actor.address,
                "custody": "self",
                "identity_scope": "global",
                "created_at": now.isoformat(),
            }
        )
    )
    certificate = json.loads(base64.b64decode(actor.certificate))
    cert_path = "team-certs/" + TEAM.replace("__", "____").replace(":", "__") + ".pem"
    (home / "team-certs").mkdir(mode=0o700)
    (home / cert_path).write_text(json.dumps(certificate))
    (home / cert_path).chmod(0o600)
    membership = {
        "team_id": TEAM,
        "alias": certificate["alias"],
        "cert_path": cert_path,
    }
    (home / "teams.yaml").write_text(
        json.dumps({"active_team": TEAM, "memberships": [membership]})
    )
    (home / "workspace.yaml").write_text(
        json.dumps(
            {
                "aweb_url": str(env.client.base_url),
                "memberships": [{**membership, "workspace_id": actor.workspace_id}],
            }
        )
    )
    _pem(home / "signing.key", "ED25519 PRIVATE KEY", actor.signing_key)
    return home


def _environment(env, root: Path, home: Path, registry_url: str) -> dict:
    child = {
        k: v for k, v in os.environ.items() if not k.startswith(("AWEB_", "AWID_"))
    }
    child.update(
        AWEB_IDENTITY_HOME=str(home),
        AWEB_URL=str(env.client.base_url),
        AWID_REGISTRY_URL=registry_url,
        HOME=str(root),
        XDG_CONFIG_HOME=str(root / "config"),
    )
    return child


async def _cli(binary, cwd, env, *args):
    """Run the CLI; its JSON is stdout, its warnings stderr."""
    proc = await asyncio.create_subprocess_exec(
        str(binary),
        *args,
        cwd=cwd,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(proc.communicate(), 30)
    assert proc.returncode == 0, (out.decode(), err.decode())
    return json.loads(out)


async def _send(binary, root, child, body):
    sent = await _cli(
        binary,
        root,
        child,
        "--json",
        "mail",
        "send",
        "--to",
        RECEIVER,
        "--subject",
        "Hello",
        "--plaintext",
        "--body",
        body,
    )
    return sent["message_id"]


async def _read(env, receiver, message_id):
    """The message as the receiver's service returns it."""
    shown = await env.client.get(
        f"/v1/messages/{message_id}", auth=messaging_actor_auth(receiver)
    )
    assert shown.status_code == 200, shown.text
    return shown.json()


async def _publish(env, actor, announcement):
    body = json.dumps(announcement).encode()
    return await env.client.post(
        "/v1/contacts/replacement-announcements",
        content=body,
        auth=messaging_actor_auth(actor),
        headers={"Content-Type": "application/json"},
    )


def _announce(controller, claims):
    return {
        **claims,
        "controller_signature": sign_message(controller, canonical_json_bytes(claims)),
    }


async def _chat(binary, root, child, body):
    sent = await _cli(
        binary,
        root,
        child,
        "--json",
        "chat",
        "send-and-leave",
        "--plaintext",
        RECEIVER,
        body,
    )
    return sent["session_id"]


async def _chat_history(env, receiver, session_id):
    """The session's messages as the receiver's service returns them."""
    shown = await env.client.get(
        f"/v1/chat/sessions/{session_id}/messages",
        auth=messaging_actor_auth(receiver),
    )
    assert shown.status_code == 200, shown.text
    return shown.json()["messages"]


async def _chat_streamed(env, receiver, session_id, count):
    """The first ``count`` message events the receiver's stream replays."""
    deadline = _wire(datetime.now(timezone.utc) + timedelta(seconds=30))
    events = []
    async with env.client.stream(
        "GET",
        f"/v1/chat/sessions/{session_id}/stream",
        params={"deadline": deadline, "after_seq": 0},
        auth=messaging_actor_auth(receiver),
    ) as response:
        assert response.status_code == 200
        async for line in response.aiter_lines():
            if line.startswith("data: "):
                event = json.loads(line[len("data: ") :])
                if event.get("type") == "message":
                    events.append(event)
                    if len(events) == count:
                        break
    return events


def _wire(moment):
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


@pytest.mark.usefixtures("source_cli_binary")
@pytest.mark.asyncio
async def test_a_replacement_announcement_reaches_the_new_keys_messages(
    privacy_app, tmp_path
):
    env = privacy_app
    env.app.state.public_origin = str(env.client.base_url).rstrip("/")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    binary = Path(os.environ["AW_TEST_CLI_BINARY"])
    registry = application_registry_client(env.app.state)

    old = (
        await admit_privacy_actor(
            env, "alice", address=SENDER, new_identity=True, member_alias="person"
        )
    ).registered
    receiver = (
        await admit_privacy_actor(
            env, "bob", address=RECEIVER, new_identity=True, member_alias="contact"
        )
    ).registered

    async with _registry_http(env.registry_app) as (registry_url, _server):
        old_root = tmp_path / "alice-old"
        old_env = _environment(
            env, old_root, _home(env, old_root, old, now), registry_url
        )
        first = await _send(binary, old_root, old_env, "before the loss")
        session = await _chat(binary, old_root, old_env, "chat before the loss")

        # The key is lost. The person's replacement ID takes the address: a
        # new key and did:aw, the address reassigned by its controller.
        new_key = SigningKey.generate()
        new_did_key = did_from_public_key(bytes(new_key.verify_key))
        new_did_aw = (await registry.register_did(new_did_key, bytes(new_key))).did_aw
        controller = await env.registry.ensure_namespace(domain=DOMAIN)
        await registry.reassign_address(DOMAIN, "person", new_did_aw, controller)
        # The lost key's agent is archived and its team certificate revoked.
        await archive_messaging_actor(
            env.db,
            env.redis,
            team_id=TEAM,
            agent_id=old.agent_id,
            registry_client=registry,
        )
        team_name, team_domain = TEAM.split(":", 1)
        await registry.revoke_team_certificate(
            team_domain,
            team_name,
            team_controller_signing_key=env.team_sk,
            certificate_id=json.loads(base64.b64decode(old.certificate))[
                "certificate_id"
            ],
        )
        replacement = await admit_messaging_actor(
            env,
            alias="person",
            team_id=TEAM,
            existing_identity=RegisteredMessagingActor(
                signing_key=bytes(new_key),
                did_key=new_did_key,
                stable_id=new_did_aw,
                address=SENDER,
                team_id=TEAM,
                agent_id="",
                workspace_id="",
                certificate="",
            ),
        )

        # The address controller announces the replacement.
        controller_did = (await registry.get_namespace(DOMAIN)).controller_did
        claims = {
            "address": SENDER,
            "controller_did": controller_did,
            "old_did": old.stable_id,
            "new_did": new_did_key,
            "timestamp": _wire(datetime.now(timezone.utc)),
        }
        announcement = _announce(controller, claims)

        # The service keeps only an announcement the address's current
        # resolution supports, given by the replacement key itself.
        stranger = SigningKey.generate()
        refusals = {
            "replacement_not_caller": (receiver, announcement),
            "replacement_signature_invalid": (
                replacement,
                {
                    **claims,
                    "controller_signature": sign_message(
                        bytes(stranger), canonical_json_bytes(claims)
                    ),
                },
            ),
            "replacement_controller_mismatch": (
                replacement,
                _announce(
                    bytes(stranger),
                    {
                        **claims,
                        "controller_did": did_from_public_key(
                            bytes(stranger.verify_key)
                        ),
                    },
                ),
            ),
            "replacement_timestamp_stale": (
                replacement,
                _announce(
                    controller,
                    {
                        **claims,
                        "timestamp": _wire(
                            datetime.now(timezone.utc) - timedelta(days=8)
                        ),
                    },
                ),
            ),
            "replacement_old_did_invalid": (
                replacement,
                _announce(controller, {**claims, "old_did": new_did_aw}),
            ),
        }
        for code, (caller, refused) in refusals.items():
            response = await _publish(env, caller, refused)
            assert response.status_code == 403, (code, response.text)
            assert response.json()["detail"]["code"] == code, response.text

        new_root = tmp_path / "alice-new"
        new_env = _environment(
            env, new_root, _home(env, new_root, replacement, now), registry_url
        )
        unannounced = await _send(binary, new_root, new_env, "before the announcement")
        assert (await _read(env, receiver, unannounced)).get(
            "replacement_announcement"
        ) is None

        published = await _publish(env, replacement, announcement)
        assert published.status_code == 200, published.text

        # Every message the new key signed at this address carries it, and it
        # verifies as the client checks it: the controller's signature over
        # the canonical claims, the message's signer as new_did, and the
        # address's earlier stable ID as old_did.
        before = await _read(env, receiver, first)
        for message_id in (
            unannounced,
            await _send(binary, new_root, new_env, "after"),
        ):
            shown = await _read(env, receiver, message_id)
            assert shown["replacement_announcement"] == announcement
            signed = json.loads(shown["signed_payload"])
            assert signed["from_did"] == announcement["new_did"]
            assert before["from_stable_id"] == announcement["old_did"]
            verify_did_key_signature(
                did_key=announcement["controller_did"],
                payload=canonical_json_bytes(claims),
                signature_b64=announcement["controller_signature"],
            )
        # A message the lost key signed carries none.
        assert before.get("replacement_announcement") is None

        # Chat carries it the same way: history and the stream both attach it
        # to the new key's message, and not to the lost key's.
        # The two keys' chats are separate sessions, so no page mixes them; the
        # per-message rule is pinned by the mail checks above (aweb-aegm.25.4).
        replaced = await _chat(binary, new_root, new_env, "chat after")
        for session_id, expected in ((session, None), (replaced, announcement)):
            history = await _chat_history(env, receiver, session_id)
            streamed = await _chat_streamed(env, receiver, session_id, len(history))
            for messages in (history, streamed):
                assert len(messages) == 1, messages
                assert messages[0].get("replacement_announcement") == expected, messages
