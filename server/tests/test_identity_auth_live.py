"""Opt-in live ID-tree authentication through genuine signed HTTP requests.

The same real AWID, PostgreSQL and Redis serve both the warm ordinary path and
the live neighbour. The test endpoint invokes the public auth composition; it
does not implement dashboard linking or replace a verifier.
"""

from contextlib import aclosing
from types import SimpleNamespace
from uuid import uuid4

from fastapi import Request
import httpx
import pytest
import pytest_asyncio

from aweb.identity_auth_deps import resolve_identity_auth
from awid.id_certificates import encode_id_chain_header
from awid.registry import CachedRegistryClient
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from tests.test_dashboard_privacy import cloned_privacy_app
from tests.test_id_chain_request_auth import (
    ROOT,
    VECTORS,
    _fixture_signer,
    _signed_fixture_certificate,
)
from tests.test_request_auth_v2_http import v2_headers

__all__ = ["cloned_privacy_app"]


@pytest_asyncio.fixture
async def live_auth_world(cloned_privacy_app):
    env = cloned_privacy_app
    writer = env.app.state.awid_registry_client
    domain = f"live-auth-{uuid4().hex}.test"
    await env.registry.ensure_namespace(
        domain=domain, controller=bytes.fromhex(ROOT["seed_hex"])
    )
    key = VECTORS["keys"]["alice"]
    stable = (
        await writer.register_did(key["did_key"], bytes.fromhex(key["seed_hex"]))
    ).did_aw
    human = _signed_fixture_certificate(
        "alice",
        domain=domain,
        identity=stable,
        parent={"kind": "namespace", "id": domain},
        issuer="root",
    )
    bundle = {"v": 1, "type": "aweb.id-chain", "certificates": [human]}
    receipt = await writer.register_id_certificate(
        bundle, signer=_fixture_signer("alice"), expected_head=None, invitation_id=None
    )

    @env.app.post("/_test/identity-auth/{mode}")
    async def authenticate(request: Request, mode: str):
        if mode == "ordinary":
            identity = await resolve_identity_auth(request)
        else:
            identity = await resolve_identity_auth(request, live=mode == "live")
        return {
            "did_aw": identity.did_aw,
            "did_key": identity.did_key,
            "kind": request.state.id_chain_result["kind"],
        }

    async with aclosing(
        CachedRegistryClient(
            writer.registry_url,
            env.redis,
            transport=env.registry.transport,
            service_token=writer.service_token,
            domain_verifier=env.registry.namespace_authority,
            timeout_seconds=FIXTURE_CLIENT_SECONDS,
        )
    ) as reader:
        env.app.state.awid_registry_client = reader

        async def send(*, key="alice", carried=True, local=False, mode="ordinary"):
            selected = VECTORS["keys"][key]
            env.actors["alice"].did = selected["did_key"]
            env.actors["alice"].sk = bytes.fromhex(selected["seed_hex"])
            path = f"/_test/identity-auth/{mode}"
            headers = v2_headers(
                env,
                "identity",
                method="POST",
                path=path,
                identity_did_aw="" if local else stable,
            )
            if carried:
                headers["X-AWID-ID-Chain"] = encode_id_chain_header(bundle)
            return await env.client.post(path, headers=headers)

        try:
            yield SimpleNamespace(
                env=env,
                writer=writer,
                reader=reader,
                domain=domain,
                stable=stable,
                bundle=bundle,
                receipt=receipt,
                send=send,
            )
        finally:
            env.app.state.awid_registry_client = writer


@pytest.mark.asyncio
@pytest.mark.parametrize("carried", [True, False], ids=["carried", "enrolled-omission"])
async def test_new_key_after_warm_status_needs_live_chain(live_auth_world, carried):
    world = live_auth_world
    first = await world.send(carried=carried)
    assert first.status_code == 200, first.text
    old, new = (VECTORS["keys"][name] for name in ("alice", "alice_rotated"))
    await world.writer.rotate_key(
        world.stable,
        new["did_key"],
        bytes.fromhex(old["seed_hex"]),
        bytes.fromhex(new["seed_hex"]),
    )
    before = len(world.env.registry.transport.calls)
    # Both old ordinary defaults keep the specified cache policy. This is the
    # reported refusal, not an API-signature-only red.
    for mode in ("ordinary", "explicit-false"):
        stale = await world.send(key="alice_rotated", carried=carried, mode=mode)
        assert (stale.status_code, stale.json()) == (
            403,
            {"detail": "subject_mismatch"},
        )
    assert not any(
        call.url.path == "/v1/id-certificates/status"
        for call in world.env.registry.transport.calls[before:]
    )
    current = await world.send(key="alice_rotated", carried=carried, mode="live")
    assert current.status_code == 200, current.text
    assert current.json() == {
        "did_aw": world.stable,
        "did_key": new["did_key"],
        "kind": "human",
    }
    assert any(
        call.url.path == "/v1/id-certificates/status"
        for call in world.env.registry.transport.calls[before:]
    )
    # The live success does not authorize the retired signing key. The existing
    # stable-ID binding owner rejects it before any chain-status decision.
    obsolete = await world.send(key="alice", carried=carried, mode="live")
    assert (obsolete.status_code, obsolete.json()) == (
        401,
        {"detail": "did:aw does not match Authorization did:key"},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("carried", [True, False], ids=["carried", "enrolled-omission"])
async def test_live_chain_cold_current_human(live_auth_world, carried):
    response = await live_auth_world.send(mode="live", carried=carried)
    assert response.status_code == 200, response.text
    assert response.json()["kind"] == "human"


@pytest.mark.asyncio
@pytest.mark.parametrize("local", [True, False], ids=["key-only", "registered"])
async def test_live_chain_refuses_warm_revocation(live_auth_world, local):
    world = live_auth_world
    if local:
        certificate = _signed_fixture_certificate(
            "coordinator",
            domain=world.domain,
            identity=VECTORS["keys"]["coordinator"]["did_key"],
            parent={"kind": "identity", "id": world.stable},
            issuer="alice",
        )
        world.bundle["certificates"].append(certificate)
    key = "coordinator" if local else "alice"
    first = await world.send(key=key, local=local)
    assert first.status_code == 200, first.text
    await world.writer.revoke_id_certificate(
        world.domain,
        world.stable,
        signer=_fixture_signer("root"),
        expected_head=world.receipt["certificate_id"],
    )
    ordinary = await world.send(key=key, local=local)
    assert ordinary.status_code == 200, ordinary.text
    live = await world.send(key=key, local=local, mode="live")
    assert (live.status_code, live.json()) == (403, {"detail": "revoked"})


@pytest.mark.asyncio
async def test_live_chain_outage_has_no_warm_fallback(live_auth_world, monkeypatch):
    world = live_auth_world
    assert (await world.send()).status_code == 200

    def status_outage(request, response):
        if request.url.path == "/v1/id-certificates/status":
            assert response.status_code == 200
            return httpx.Response(503, json={"detail": "unavailable"})
        return None

    # A real successful status response is lost in transit; only the external
    # transport fails, not any auth, cache or verification owner.
    monkeypatch.setattr(world.env.registry.transport, "fault", status_outage)
    assert (await world.send()).status_code == 200
    refused = await world.send(mode="live")
    assert (refused.status_code, refused.json()) == (
        503,
        {"detail": "evidence_unavailable"},
    )
