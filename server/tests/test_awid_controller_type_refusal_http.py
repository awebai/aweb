"""AWID and team-auth request purposes cannot be interchanged."""

import json

from request_signing import RequestSigner
import pytest

from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401

__all__ = ["privacy_app"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "purpose,expected", [(None, 200), ("aweb.awid-controller-request", 401)]
)
async def test_team_auth_rejects_awid_purpose_even_with_otherwise_valid_claims(
    privacy_app, purpose, expected
):
    env = privacy_app
    env.app.state.public_origin = str(env.client.base_url).rstrip("/")
    actor = env.actors["alice"]
    content = json.dumps(
        {"to_did": env.actors["bob"].did, "subject": "purpose", "body": "bound"}
    ).encode()
    claims = {"domain": "local", "operation": "create_team"}
    if purpose:
        claims["type"] = purpose
    response = await env.client.post(
        "/v1/messages",
        content=content,
        auth=RequestSigner(
            actor.sk, actor.did, team_id=TEAM, certificate=actor.certificate, **claims
        ),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == expected, response.text
