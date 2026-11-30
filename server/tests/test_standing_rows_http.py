"""The live connect route writes the positive standing row (aeal.5.4).

A live /v1/connect binds the member's row to the exact checked credential and
the registry selected for the team's domain. An ordinary request that moves
the row to another certificate cannot fill that binding, so it clears it
(docs/aweb-sot.md, "Local membership evidence for standing").
"""

from contextlib import aclosing
from uuid import uuid4

import httpx
import pytest
from awid.dns_verify import DomainAuthority
from awid.registry import CachedRegistryClient
from awid.team_certificate import verify_team_certificate_claims
from awid_service.deps import get_domain_verifier
from messaging_actor_support import carried_chain_header, stack_root_namespace
from test_cli_never_grants import registry_listener
from test_id_chain_request_auth import ROOT
from test_dashboard_privacy import privacy_app as privacy_app
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _signed_team_headers,
)

__all__ = ["privacy_app"]


async def _register(env, writer, name, team_id, did_key):
    cert = _make_certificate(
        env.team_sk,
        env.team_did,
        did_key,
        team_id=team_id,
        alias="alice",
        identity_scope="local",
        certificate_id="standing-" + uuid4().hex,
    )
    header = _encode_certificate(cert)
    await writer.register_team_certificate(
        "example.test",
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=cert["certificate_id"],
        member_did_key=did_key,
        member_did_aw=None,
        member_address=None,
        alias="alice",
        identity_scope="local",
        certificate=header,
    )
    return cert, header


async def _binding(env, team_id, did_key):
    return dict(
        await env.db.fetch_one(
            "SELECT certificate_id, standing_certificate_sha256, standing_issuer "
            "FROM {{tables.agents}} WHERE team_id=$1 AND did_key=$2 AND deleted_at IS NULL",
            team_id,
            did_key,
        )
    )


@pytest.mark.asyncio
async def test_live_connect_binds_the_row_and_an_ordinary_replacement_clears_it(
    privacy_app,
):
    env = privacy_app
    chain_domain = await stack_root_namespace(env)
    async with registry_listener(env) as (writer, origin):

        async def namespace_authority(domain: str) -> DomainAuthority:
            # The team's namespace, and the root namespace that issues the
            # member's carried creator chain.
            assert domain in {"example.test", chain_domain}
            controller = (
                env.namespace_did if domain == "example.test" else ROOT["did_key"]
            )
            return DomainAuthority(controller, origin, "_awid." + domain)

        env.registry_app.dependency_overrides[get_domain_verifier] = lambda: (
            namespace_authority
        )
        name = "standing-" + uuid4().hex[:12]
        team_id = name + ":example.test"
        await writer.register_team(
            domain="example.test",
            name=name,
            display_name="Standing rows",
            team_did_key=env.team_did,
            visibility="public",
            namespace_controller_signing_key=env.namespace_sk,
        )
        async with aclosing(
            CachedRegistryClient(
                registry_url=origin,
                redis_client=env.redis,
                transport=httpx.ASGITransport(app=env.registry_app),
                service_token=writer.service_token,
                domain_verifier=namespace_authority,
            )
        ) as reader:
            env.app.state.awid_registry_client = reader
            signing_key, _, did_key = _make_keypair()
            cert, header = await _register(env, writer, name, team_id, did_key)
            body = b"{}"
            response = await env.client.post(
                "/v1/connect",
                content=body,
                headers={
                    **_signed_team_headers(signing_key, did_key, team_id, header, body),
                    "X-AWID-ID-Chain": await carried_chain_header(env, did_key),
                    "Content-Type": "application/json",
                },
            )
            assert response.status_code == 200, response.text
            checked = verify_team_certificate_claims(
                header, subject_did_key=did_key, team_did_key=env.team_did
            )
            assert await _binding(env, team_id, did_key) == {
                "certificate_id": cert["certificate_id"],
                "standing_certificate_sha256": checked.fingerprint,
                "standing_issuer": await reader.registry_audience("example.test"),
            }

            await writer.revoke_team_certificate(
                "example.test",
                name,
                team_controller_signing_key=env.team_sk,
                certificate_id=cert["certificate_id"],
            )
            replacement, replacement_header = await _register(
                env, writer, name, team_id, did_key
            )
            roster = await env.client.get(
                "/v1/agents",
                headers={
                    **_signed_team_headers(
                        signing_key, did_key, team_id, replacement_header
                    ),
                    # A changed certificate is admitted on the key's chain,
                    # on an ordinary request as at connect.
                    "X-AWID-ID-Chain": await carried_chain_header(env, did_key),
                },
            )
            assert roster.status_code == 200, roster.text
            assert await _binding(env, team_id, did_key) == {
                "certificate_id": replacement["certificate_id"],
                "standing_certificate_sha256": None,
                "standing_issuer": None,
            }
