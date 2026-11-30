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


async def _connect_global_member(
    env, *, sk, did_key: str, stable_did: str, status: int = 200
) -> dict:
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
    assert response.status_code == status, response.text
    return response.json()


@asynccontextmanager
async def _registered_identity(env, monkeypatch, *, sk, did_key: str):
    """Serve real AWID for a fresh root-controlled namespace whose authority
    the exact DNS answers, and register the key's did:aw, not yet enrolled.

    Yields the writer, the app's cached client, the namespace and its
    controller: a one-item list the test replaces to rotate the root."""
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
            registered = await writer.register_did(did_key, sk)
            assert registered.did_aw == stable_id_from_did_key(did_key)
            yield writer, cached, domain, controller
        finally:
            env.app.state.awid_registry_client = writer
            await cached.aclose()


@pytest.mark.asyncio
async def test_never_enrolled_did_aw_is_not_admitted(privacy_app, monkeypatch):
    """A registered did:aw with no identity tree has no creator chain: its
    connect is refused and no member exists to send."""
    env = privacy_app
    sk, did_key = bytes.fromhex(ALICE["seed_hex"]), ALICE["did_key"]
    async with _registered_identity(env, monkeypatch, sk=sk, did_key=did_key):
        refused = await _connect_global_member(
            env,
            sk=sk,
            did_key=did_key,
            stable_did=stable_id_from_did_key(did_key),
            status=403,
        )
        assert refused["detail"] == "member_chain_required"
        assert (
            await env.db.fetch_val(
                "SELECT count(*) FROM {{tables.agents}} "
                "WHERE team_id = $1 AND did_key = $2",
                TEAM,
                did_key,
            )
            == 0
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tree_state, reason",
    [
        ("revoked", "revoked"),
        ("root-replaced", "root_replaced"),
        ("current", None),
    ],
)
@pytest.mark.parametrize(
    "presentation", ["claims-did-aw", "omits-did-aw", "claimless-team-certificate"]
)
async def test_stored_did_aw_gets_the_tree_status_of_a_claimed_one(
    privacy_app, monkeypatch, tree_state, reason, presentation
):
    env = privacy_app
    sk, did_key = bytes.fromhex(ALICE["seed_hex"]), ALICE["did_key"]
    stable = stable_id_from_did_key(did_key)
    async with _registered_identity(env, monkeypatch, sk=sk, did_key=did_key) as (
        writer,
        cached,
        domain,
        controller,
    ):
        # The registered creator chain is the evidence that admits the member;
        # the tree changes after the connect.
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
        await _connect_global_member(env, sk=sk, did_key=did_key, stable_did=stable)
        if tree_state == "revoked":
            await writer.revoke_id_certificate(
                domain,
                stable,
                signer=_fixture_signer("root"),
                expected_head=receipt["certificate_id"],
            )
        elif tree_state == "root-replaced":
            controller[0] = VECTORS["keys"]["root_rotated"]
            await writer.rotate_namespace_controller(
                domain,
                controller[0]["did_key"],
                bytes.fromhex(controller[0]["seed_hex"]),
            )
        # The tree changes after the connect's 60s observations (binding, and
        # the namespace's identity-tree status: enrolled and valid) expire.
        identity_binding_cache(env.app.state).clear()
        await cached._invalidate_id_status_cache(domain)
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
