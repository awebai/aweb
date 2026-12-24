"""Act over HTTP as a member of the privacy fixtures' team."""

from __future__ import annotations

import base64
import json

from test_dashboard_privacy import TEAM
from test_messages_http import _signed_team_headers


def headers(actor, body=b""):
    return {
        **_signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate, body),
        "Content-Type": "application/json",
    }


async def mint_grant(env, *, alias, grant_did_key, scopes):
    """The admitted member mints a session grant through the route."""
    body = json.dumps({"grant_did_key": grant_did_key, "scopes": scopes}).encode()
    minted = await env.client.post(
        "/v1/identity-grants", content=body, headers=headers(env.actors[alias], body)
    )
    assert minted.status_code == 200, minted.text
    return minted.json()["grant_id"]


async def admit_team_member(env, *, alias):
    """Register the actual issuer and let native connect record its accepted certificate."""
    actor = env.actors[alias]
    certificate = json.loads(base64.b64decode(actor.certificate))
    name, domain = TEAM.split(":", 1)
    sdk = env.app.state.awid_registry_client
    await sdk.register_team_certificate(
        domain,
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=certificate["certificate_id"],
        member_did_key=actor.did,
        member_did_aw=certificate.get("member_did_aw"),
        member_address=certificate.get("member_address"),
        alias=alias,
        identity_scope=certificate["identity_scope"],
        certificate=actor.certificate,
    )
    connected = await env.client.post(
        "/v1/connect", content=b"{}", headers=headers(actor, b"{}")
    )
    assert connected.status_code == 200, connected.text
    assert connected.json()["agent_id"] == str(actor.id)
    return certificate
