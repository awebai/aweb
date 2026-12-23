"""A team id is admitted only in its canonical spelling (aweb-adib).

The team key is read for the normalised team id, so a certificate the real
team key signed for a respelled id (upper case, trailing dot) verified, and
connect then keyed new team and member rows on the raw string: a second team
for the same registry team. docs/identity.md:91-92 names a team `team:domain`;
the registry registers only its canonical id (awid teams.py
_verify_certificate_blob) and the controller-read path already refuses any
other spelling (certificate_auth.py _certificate_team_scope). Real aweb app,
real AWID registry, PostgreSQL and Redis.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app as privacy_app
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _signed_team_headers,
)

__all__ = ["privacy_app"]


async def _connect(env, team_id: str):
    sk, _, did_key = _make_keypair()
    alias = "respell-" + uuid4().hex[:8]
    certificate = _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            did_key,
            team_id=team_id,
            alias=alias,
            identity_scope="local",
            certificate_id="respell-" + uuid4().hex,
        )
    )
    body = b"{}"
    response = await env.client.post(
        "/v1/connect",
        content=body,
        headers={
            **_signed_team_headers(sk, did_key, team_id, certificate, body),
            "Content-Type": "application/json",
        },
    )
    return response, did_key


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param("{upper_name}:{domain}.", id="uppercase-team-trailing-dot"),
        pytest.param("{name}:{upper_domain}", id="uppercase-domain"),
        pytest.param("{name}:{domain}.", id="trailing-dot"),
    ],
)
async def test_connect_refuses_a_respelled_team_id(privacy_app, spelling):
    env = privacy_app
    name, domain = TEAM.split(":", 1)
    respelled = spelling.format(
        name=name, domain=domain, upper_name=name.upper(), upper_domain=domain.upper()
    )
    # The neighbouring valid case: the canonical spelling connects.
    admitted, _ = await _connect(env, TEAM)
    assert admitted.status_code == 200, admitted.text
    assert admitted.json()["team_id"] == TEAM

    teams_before = await env.db.fetch_val("SELECT count(*) FROM {{tables.teams}}")
    refused, did_key = await _connect(env, respelled)
    assert refused.status_code == 401, refused.text
    assert (
        await env.db.fetch_val("SELECT count(*) FROM {{tables.teams}}") == teams_before
    )
    assert (
        await env.db.fetch_val(
            "SELECT count(*) FROM {{tables.agents}} WHERE did_key = $1", did_key
        )
        == 0
    )
