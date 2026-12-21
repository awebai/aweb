"""A contact sees a replaced ID as a verified replacement, through the real CLI.

docs/id-certificates.md:627-637: a person who loses their key gets a
replacement ID; the address controller reassigns the address and the
replacement is announced. docs/trust-model.md, "Identity Key Loss": the
namespace controller signs the announcement, and a recipient tells it from a
rotation. The receiver's client already verifies a `replacement_announcement`
on a message (cli/go/awid/client.go verifyReplacementAnnouncement); the server
keeps the announcement for the address and returns it on messages from the
new key.

Real aweb app, registry and Postgres; the real aw CLI sends and reads.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path

import pytest
from nacl.signing import SigningKey

from awid.did import did_from_public_key
from awid.signing import canonical_json_bytes, sign_message
from aweb.application_state import application_registry_client
from messaging_actor_support import (
    RegisteredMessagingActor,
    admit_messaging_actor,
    admit_privacy_actor,
    archive_messaging_actor,
    messaging_actor_headers,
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


async def _status(binary, root, child, message_id):
    shown = await _cli(
        binary, root, child, "--json", "mail", "show", "--message-id", message_id
    )
    message = shown["messages"][0]
    return message["verification_status"], json.dumps(message)


@pytest.mark.usefixtures("source_cli_binary")
@pytest.mark.asyncio
async def test_a_contact_sees_a_replaced_id_as_a_verified_replacement(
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
        bob_root = tmp_path / "bob"
        bob = _environment(
            env, bob_root, _home(env, bob_root, receiver, now), registry_url
        )
        old_root = tmp_path / "alice-old"
        old_env = _environment(
            env, old_root, _home(env, old_root, old, now), registry_url
        )

        # The contact pins the address to the person's first ID.
        first = await _send(binary, old_root, old_env, "before the loss")
        status, shown = await _status(binary, bob_root, bob, first)
        assert status == "verified", shown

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

        # The address controller announces the replacement; the replacement
        # key gives it to its service, which keeps it for the address.
        timestamp = (
            datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        controller_did = (await registry.get_namespace(DOMAIN)).controller_did
        claims = {
            "address": SENDER,
            "controller_did": controller_did,
            "old_did": old.stable_id,
            "new_did": new_did_key,
            "timestamp": timestamp,
        }
        announcement = {
            **claims,
            "controller_signature": sign_message(
                controller, canonical_json_bytes(claims)
            ),
        }
        body = json.dumps(announcement).encode()
        published = await env.client.post(
            "/v1/contacts/replacement-announcements",
            content=body,
            headers=messaging_actor_headers(replacement, body=body),
        )

        new_root = tmp_path / "alice-new"
        new_env = _environment(
            env, new_root, _home(env, new_root, replacement, now), registry_url
        )
        second = await _send(binary, new_root, new_env, "after the loss")
        status, shown = await _status(binary, bob_root, bob, second)
        assert status == "verified", (published.status_code, published.text, shown)
        assert json.loads(shown)["replacement_announcement"] == announcement
        assert published.status_code == 200, published.text

        # The contact's pin moved to the replacement: its next mail verifies
        # without the announcement being needed again.
        third = await _send(binary, new_root, new_env, "later")
        status, shown = await _status(binary, bob_root, bob, third)
        assert status == "verified", shown
