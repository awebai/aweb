"""A mail to oneself is refused before anything is stored (aweb-aegn.16).

An inbox holds mail from others (incoming means addressed to an identity and
not sent by it), so a self-addressed mail was stored, answered "delivered",
and never seen. The send now refuses it the way a self-chat is refused: 400,
with the self_send reason in HTTP and MCP, and a sentence saying what to do.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from awid.signing import sign_message
from test_dashboard_privacy import TEAM, _request, privacy_app  # noqa: F401
from test_e2ee_local_sender_read_trust import _local_sender_mail, standing_pi_env

from aweb.application_state import application_registry_client
from aweb.mcp.auth import AuthContext
from aweb.mcp.signing import HostedMessageSigningResult, canonical_signed_payload
from aweb.mcp.tools import mail as mail_tools

__all__ = ["privacy_app"]

SELF_SEND = (
    "Mail to yourself is not delivered: an inbox holds mail from others. "
    "To test your address, send to another agent or person."
)


async def _stored(db) -> tuple[int, int]:
    messages = await db.fetch_value("SELECT count(*) FROM {{tables.messages}}")
    conversations = await db.fetch_value(
        "SELECT count(*) FROM {{tables.conversations}}"
    )
    return messages, conversations


@pytest.mark.asyncio
@pytest.mark.parametrize("selector", ["to_did", "to_alias"])
async def test_a_mail_to_yourself_is_refused_and_nothing_is_stored(
    privacy_app,  # noqa: F811
    selector,
):
    env = privacy_app
    alice = env.actors["alice"]
    before = await _stored(env.db)
    target = {"to_did": alice.did} if selector == "to_did" else {"to_alias": "alice"}
    response = await _request(
        env,
        "alice",
        "POST",
        "/v1/messages",
        {**target, "subject": "self-test", "body": "testing my address"},
    )
    assert response.status_code == 400, response.text
    assert response.json() == {"detail": SELF_SEND, "reason": "self_send"}
    assert await _stored(env.db) == before


@pytest.mark.asyncio
async def test_mcp_send_mail_to_yourself_is_refused_before_signing(
    privacy_app,  # noqa: F811
    monkeypatch,
):
    env = privacy_app
    alice = env.actors["alice"]
    monkeypatch.setattr(
        mail_tools,
        "get_auth",
        lambda: AuthContext(
            team_id=TEAM,
            agent_id=str(alice.id),
            workspace_id=str(alice.workspace),
            alias="alice",
            did_key=alice.did,
            trusted_proxy=True,
        ),
    )
    signed: list[dict] = []

    async def _signer(**kwargs) -> HostedMessageSigningResult:
        signed.append(kwargs)
        payload = canonical_signed_payload(kwargs["payload"])
        return HostedMessageSigningResult(
            from_did=alice.did,
            signature=sign_message(alice.sk, payload.encode("utf-8")),
            signed_payload=payload,
            signing_key_id=alice.did,
        )

    before = await _stored(env.db)
    result = json.loads(
        await mail_tools.send_mail(
            env.infra,
            registry_client=application_registry_client(env.app.state),
            hosted_signer=_signer,
            plaintext=True,
            to="alice",
            subject="self-test",
            body="testing my address",
        )
    )
    assert result == {"error": SELF_SEND, "reason": "self_send"}
    assert signed == []
    assert await _stored(env.db) == before


@pytest.mark.usefixtures("source_cli_binary", "source_aweb_binary")
@pytest.mark.asyncio
async def test_aweb_mail_send_to_yourself_says_what_to_do(privacy_app, tmp_path):  # noqa: F811
    """The customer path: an identity mails itself to test that mail works,
    through the aweb client against the real service. (The fixture registers
    no route for its address, so the client names itself by its team alias;
    the service's refusal and the client's line are the same for either.)"""
    async with _local_sender_mail(
        privacy_app, tmp_path, True, False, False, standing=True
    ) as (_, _, _, command_dir, command_env, _):
        env = standing_pi_env(command_env, tmp_path / "standing-seat")
        bob = privacy_app.actors["bob"]
        before = await privacy_app.db.fetch_value(
            "SELECT count(*) FROM {{tables.messages}} WHERE from_did = ANY($1::text[])",
            [bob.did, bob.stable_id or bob.did],
        )
        body = tmp_path / "selftest.md"
        body.write_text("testing my address")
        send = await asyncio.create_subprocess_exec(
            env["AWEB_STANDING_CLIENT"],
            "--identity-home",
            env["AWEB_STANDING_IDENTITY_HOME"],
            "mail",
            "send",
            "--to",
            "bob",
            "--subject",
            "self-test",
            "--body-file",
            str(body),
            cwd=command_dir,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(send.communicate(), 30)
        assert send.returncode != 0, (out + err).decode()
        assert out.decode() == ""
        assert err.decode() == SELF_SEND + "\n", err.decode()
        after = await privacy_app.db.fetch_value(
            "SELECT count(*) FROM {{tables.messages}} WHERE from_did = ANY($1::text[])",
            [bob.did, bob.stable_id or bob.did],
        )
        assert after == before
