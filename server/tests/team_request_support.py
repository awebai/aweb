"""A team-certificate-signed HTTP request from a fixture actor, for the real serving test stacks."""

from __future__ import annotations

import json

from request_signing import team_auth
from test_dashboard_privacy import TEAM


async def _team_request(
    env, actor, method, path, body=None, *, team_id=TEAM, certificate=None
):
    identity = env.actors[actor]
    content = json.dumps(body).encode() if body is not None else b""
    auth = team_auth(
        identity.sk,
        identity.did,
        team_id,
        identity.certificate if certificate is None else certificate,
    )
    return await env.client.request(
        method,
        path,
        content=content,
        auth=auth,
        headers={"Content-Type": "application/json"},
    )
