"""An enrolled global ID cannot evade ID-tree status by omitting its did:aw claim.

id-certificates.md §5: enrolled omission is not a legacy success; a revoked or
root-replaced enrolled ID is refused on every lane. Real AWID routes, real aweb
app, PostgreSQL and Redis; only DNS is fixture authority.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from uuid import uuid4

import pytest

from awid.did import stable_id_from_did_key
from awid.dns_verify import DomainAuthority
from awid_service.deps import get_domain_verifier
from aweb.api import _build_awid_registry_client
from aweb.identity_binding import identity_binding_cache
from test_cli_never_grants import registry_listener
from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app as privacy_app
from test_id_chain_request_auth import (
    ALICE,
    ROOT,
    VECTORS,
    _fixture_signer,
    _signed_fixture_certificate,
)
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _signed_identity_headers,
    _signed_team_headers,
)

__all__ = ["privacy_app"]

ALIAS = "enrolled"


async def _connect_global_member(env, *, sk, did_key: str, stable_did: str) -> None:
    """Admit the enrolled key as a global member through the real connect route."""
    certificate = _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            did_key,
            team_id=TEAM,
            alias=ALIAS,
            identity_scope="global",
            member_did_aw=stable_did,
            certificate_id="global-" + uuid4().hex,
        )
    )
    body = b"{}"
    response = await env.client.post(
        "/v1/connect",
        content=body,
        headers={
            **_signed_team_headers(sk, did_key, TEAM, certificate, body),
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200, response.text


@asynccontextmanager
async def _enrolled_member(env, monkeypatch, tree_state):
    """A connected global member whose stable ID is then put in tree_state."""
    sk, did_key = bytes.fromhex(ALICE["seed_hex"]), ALICE["did_key"]
    stable = stable_id_from_did_key(did_key)
    domain = f"awtest-omit-{uuid4().hex}.test"
    async with registry_listener(env) as (writer, origin):
        env.registry_app.state.awid_public_origins = (origin,)
        controller = [ROOT]

        async def exact_dns(selected):
            assert selected == domain
            return DomainAuthority(controller[0]["did_key"], origin, "_awid." + domain)

        env.registry_app.dependency_overrides[get_domain_verifier] = lambda: exact_dns
        monkeypatch.setenv("AWID_REGISTRY_URL", origin)
        monkeypatch.setenv("AWEB_DATABASE_URL", "postgresql://unused/test")
        cached = _build_awid_registry_client(env.app, redis=env.redis)
        object.__setattr__(cached, "_domain_verifier", exact_dns)
        env.app.state.awid_registry_client = cached
        try:
            await writer.register_namespace(
                domain, ROOT["did_key"], bytes.fromhex(ROOT["seed_hex"])
            )
            assert (await writer.register_did(did_key, sk)).did_aw == stable
            await _connect_global_member(env, sk=sk, did_key=did_key, stable_did=stable)
            # Enrollment and revocation come after the connect's 60s binding
            # observation (not enrolled) has expired.
            identity_binding_cache(env.app.state).clear()
            if tree_state != "never-enrolled":
                human = _signed_fixture_certificate(
                    "alice",
                    domain=domain,
                    identity=stable,
                    parent={"kind": "namespace", "id": domain},
                    issuer="root",
                )
                receipt = await writer.register_id_certificate(
                    {"v": 1, "type": "aweb.id-chain", "certificates": [human]},
                    signer=_fixture_signer("alice"),
                    expected_head=None,
                    invitation_id=None,
                )
                if tree_state == "revoked":
                    await writer.revoke_id_certificate(
                        domain,
                        stable,
                        signer=_fixture_signer("root"),
                        expected_head=receipt["certificate_id"],
                    )
                else:
                    controller[0] = VECTORS["keys"]["root_rotated"]
                    await writer.rotate_namespace_controller(
                        domain,
                        controller[0]["did_key"],
                        bytes.fromhex(controller[0]["seed_hex"]),
                    )
            yield sk, did_key, stable
        finally:
            env.app.state.awid_registry_client = writer
            await cached.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tree_state, reason",
    [
        ("revoked", "revoked"),
        ("root-replaced", "root_replaced"),
        ("never-enrolled", None),
    ],
)
@pytest.mark.parametrize(
    "presentation", ["claims-did-aw", "omits-did-aw", "claimless-team-certificate"]
)
async def test_stored_did_aw_gets_the_tree_status_of_a_claimed_one(
    privacy_app, monkeypatch, tree_state, reason, presentation
):
    env = privacy_app
    async with _enrolled_member(env, monkeypatch, tree_state) as (sk, did_key, stable):
        body = json.dumps(
            {
                "to_did": env.actors["carol"].did,
                "subject": "omission",
                "body": "hello",
            }
        ).encode()
        if presentation == "claimless-team-certificate":
            certificate = _encode_certificate(
                _make_certificate(
                    env.team_sk,
                    env.team_did,
                    did_key,
                    team_id=TEAM,
                    alias=ALIAS,
                    identity_scope="local",
                    certificate_id="claimless-" + uuid4().hex,
                )
            )
            auth = _signed_team_headers(sk, did_key, TEAM, certificate, body)
        else:
            claim = stable if presentation == "claims-did-aw" else ""
            auth = _signed_identity_headers(sk, did_key, claim, body)
        before = await env.db.fetch_val("SELECT count(*) FROM {{tables.messages}}")
        response = await env.client.post(
            "/v1/messages",
            content=body,
            headers={**auth, "Content-Type": "application/json"},
        )
        if reason is None:
            assert response.status_code == 200, response.text
            assert (
                await env.db.fetch_val(
                    "SELECT from_did FROM {{tables.messages}} "
                    "ORDER BY created_at DESC LIMIT 1"
                )
                == stable
            )
        else:
            assert response.status_code == 403, response.text
            assert response.json()["detail"] == reason
        assert await env.db.fetch_val(
            "SELECT count(*) FROM {{tables.messages}}"
        ) == before + (reason is None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tree_state, reason",
    [
        ("revoked", "revoked"),
        ("root-replaced", "root_replaced"),
        ("never-enrolled", None),
    ],
)
async def test_proxied_mcp_actor_gets_the_tree_status_of_its_stored_did_aw(
    privacy_app, monkeypatch, tree_state, reason
):
    """aweb-advl.8: the trusted-proxy MCP lane adopts the actor row's did:aw.

    The proxy names the actor; it vouches for nothing about that actor's
    ID-tree standing, so the adopted stable ID gets the same status check as
    a claimed one (id-certificates.md §5, enrolled omission).
    """
    from httpx import ASGITransport, AsyncClient
    from starlette.responses import JSONResponse

    from aweb.internal_auth import build_internal_auth_header_value
    from aweb.mcp.auth import MCPAuthMiddleware, get_auth

    env = privacy_app
    secret = "advl8-test-disposable-secret"
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)
    async with _enrolled_member(env, monkeypatch, tree_state) as (_, did_key, stable):
        agent_id = str(
            await env.db.fetch_val(
                "SELECT agent_id FROM {{tables.agents}} "
                "WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL",
                TEAM,
                did_key,
            )
        )
        reached = []

        async def tool_app(scope, receive, send):
            auth = get_auth()
            reached.append(auth.did_aw)
            await JSONResponse({"did_aw": auth.did_aw})(scope, receive, send)

        middleware = MCPAuthMiddleware(app=tool_app, db_infra=env.infra)
        user_id = str(uuid4())
        headers = {
            "X-Team-ID": TEAM,
            "X-User-ID": user_id,
            "X-AWEB-Actor-ID": agent_id,
            "X-AWEB-Auth": build_internal_auth_header_value(
                secret=secret,
                team_id=TEAM,
                principal_type="u",
                principal_id=user_id,
                actor_id=agent_id,
            ),
        }
        async with AsyncClient(
            transport=ASGITransport(app=_with_app_state(middleware, env.app)),
            base_url="http://test",
        ) as client:
            response = await client.post("/mcp", headers=headers, content=b"{}")
        if reason is None:
            assert response.status_code == 200, response.text
            assert reached == [stable]
        else:
            assert response.status_code == 403, response.text
            assert response.json()["error"] == reason
            assert reached == []


def _with_app_state(inner, app):
    """Serve inner as the mounted MCP app is served: scope["app"] is the aweb app."""

    async def mounted(scope, receive, send):
        if scope["type"] == "http":
            scope = {**scope, "app": app}
        await inner(scope, receive, send)

    return mounted
