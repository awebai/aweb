"""A teammate revoked at the registry is not a current member on the roster.

docs/identity-messaging-contract.md:93-96: a revoked admitting certificate adds
no membership, and the same certificate-standing owner checks it. The client
verifies a same-team sender against the reader's roster
(docs/trust-model.md:617-625), so the roster applies that owner too.
"""

import base64
import json

import pytest
from aweb.application_state import application_registry_client

from test_cli_human_reply import _cli
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_e2ee_local_sender_read_trust import _local_sender_mail
from test_messages_http import _signed_team_headers

__all__ = ["privacy_app"]


async def _revoke_at_registry(env, actor):
    certificate = json.loads(base64.b64decode(actor.certificate))
    team_name, domain = certificate["team_id"].split(":", 1)
    await application_registry_client(env.app.state).revoke_team_certificate(
        domain,
        team_name,
        team_controller_signing_key=env.team_sk,
        certificate_id=certificate["certificate_id"],
    )


@pytest.mark.usefixtures("source_cli_binary")
@pytest.mark.asyncio
@pytest.mark.parametrize("revoked", [False, True])
async def test_a_teammate_revoked_at_the_registry_is_not_verified(
    privacy_app, tmp_path, revoked
):
    env = privacy_app
    async with _local_sender_mail(env, tmp_path, False, False, False) as (
        message_id,
        _,
        binary,
        command_dir,
        command_env,
        _,
    ):
        if revoked:
            await _revoke_at_registry(env, env.actors["alice"])

        shown = await _cli(
            binary,
            command_dir,
            command_env,
            "mail",
            "show",
            "--message-id",
            message_id,
            "--json",
        )
        expected = "identity_mismatch" if revoked else "verified"
        assert shown["messages"][0]["verification_status"] == expected, shown

        bob = env.actors["bob"]
        roster = await env.client.get(
            "/v1/agents",
            headers=_signed_team_headers(bob.sk, bob.did, TEAM, bob.certificate),
        )
        assert roster.status_code == 200, roster.text
        listed = {agent["alias"] for agent in roster.json()["agents"]}
        # The reader and an unrevoked neighbour stay on the roster either way.
        assert {"bob", "carol"} <= listed, listed
        assert ("alice" in listed) is not revoked, listed
