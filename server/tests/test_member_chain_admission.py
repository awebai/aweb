"""Member admission requires a creator-signed position in the identity tree.

A library-mode (hosted) service admits a member, or accepts a changed
certificate for one, only with the shared verifier's valid agent result for
that exact key. A standalone service keeps genuine implicit local onboarding:
teams in the reserved namespace ``local`` admit chainless members there.
These run the real aweb and AWID services over HTTP with a raw client that
adds nothing a test does not name.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from uuid import uuid4

import pytest
import pytest_asyncio
from aweb.api import _build_awid_registry_client, create_app
from aweb.member_admission import MemberAdmission
from aweb.routes.connect import connect_agent

from awid.dns_verify import DomainAuthority
from awid.id_certificates import encode_id_chain_header
from awid.registry import CachedRegistryClient
from awid_service.deps import get_domain_verifier
from test_cli_never_grants import registry_listener
from test_connect_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _register_controller,
    _signed_request,
)
from test_dashboard_privacy import privacy_app as privacy_app
from test_dashboard_privacy import privacy_stack
from test_id_chain_request_auth import (
    ALICE,
    ROOT,
    _fixture_signer,
    _signed_fixture_certificate,
)

__all__ = ["privacy_app"]


@pytest_asyncio.fixture
async def hosted_app(shared_test_pool, monkeypatch):
    """The real stack under the hosted service's policy."""
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        member_admission=MemberAdmission.CREATOR_CHAIN,
    ) as env:
        yield env


BODY = json.dumps(
    {"hostname": "Mac.local", "workspace_path": "/tmp/repo", "role": "developer"}
).encode()


@asynccontextmanager
async def chain_registry(env, monkeypatch):
    """Serve AWID with a DNS-verified namespace whose root issues chains."""
    domain = f"awtest-admit-{uuid4().hex}.test"
    async with registry_listener(env) as (writer, origin):
        env.registry_app.state.awid_public_origins = (origin,)

        async def exact_dns(selected):
            assert selected == domain
            return DomainAuthority(ROOT["did_key"], origin, "_awid." + domain)

        env.registry_app.dependency_overrides[get_domain_verifier] = lambda: exact_dns
        monkeypatch.setenv("AWID_REGISTRY_URL", origin)
        monkeypatch.setenv("AWEB_DATABASE_URL", "postgresql://unused/test")
        cached = _build_awid_registry_client(env.app, redis=env.redis)
        object.__setattr__(cached, "_domain_verifier", exact_dns)
        env.app.state.awid_registry_client = cached
        await writer.register_namespace(
            domain, ROOT["did_key"], bytes.fromhex(ROOT["seed_hex"])
        )
        try:
            yield writer, domain
        finally:
            env.app.state.awid_registry_client = writer
            env.registry_app.dependency_overrides.pop(get_domain_verifier, None)
            await cached.aclose()


def root_agent_chain(domain, did_key):
    """The namespace root certifies this local agent key: no_human."""
    return {
        "v": 1,
        "type": "aweb.id-chain",
        "certificates": [
            _signed_fixture_certificate(
                "root-agent",
                domain=domain,
                identity=did_key,
                parent={"kind": "namespace", "id": domain},
                issuer="root",
            )
        ],
    }


async def person_agent_chain(writer, domain, did_key):
    """A registered person certifies this local agent key: nearest_human."""
    await writer.register_did(ALICE["did_key"], bytes.fromhex(ALICE["seed_hex"]))
    human = _signed_fixture_certificate(
        "alice",
        domain=domain,
        identity=ALICE["did_aw"],
        parent={"kind": "namespace", "id": domain},
        issuer="root",
    )
    await writer.register_id_certificate(
        {"v": 1, "type": "aweb.id-chain", "certificates": [human]},
        signer=_fixture_signer("alice"),
        expected_head=None,
        invitation_id=None,
    )
    agent = _signed_fixture_certificate(
        "coordinator",
        domain=domain,
        identity=did_key,
        parent={"kind": "identity", "id": ALICE["did_aw"]},
        issuer="alice",
    )
    return {"v": 1, "type": "aweb.id-chain", "certificates": [human, agent]}


async def member_rows(env, team_id):
    return {
        table: await env.db.fetch_val(
            f"SELECT count(*) FROM {{{{tables.{table}}}}} WHERE team_id = $1",
            team_id,
        )
        for table in ("teams", "agents", "workspaces")
    }


async def raw_connect(env, team_id, *, chain=None, alias="alice", key=None):
    """Connect as a raw HTTP client: no aw, and no chain unless one is given."""
    team_sk, _, team_did_key = _make_keypair()
    agent_sk, _, agent_did_key = key or _make_keypair()
    await _register_controller(env, team_did_key, team_id)
    certificate = _make_certificate(
        team_sk,
        team_did_key,
        agent_did_key,
        team_id=team_id,
        alias=alias,
        identity_scope="local",
    )
    headers = _signed_request(agent_sk, agent_did_key, team_id, BODY)
    headers["X-AWID-Team-Certificate"] = _encode_certificate(certificate)
    headers["Content-Type"] = "application/json"
    if chain is not None:
        headers["X-AWID-ID-Chain"] = encode_id_chain_header(chain)
    return await env.client.post("/v1/connect", content=BODY, headers=headers)


def test_the_construction_fixes_the_admission_policy():
    assert create_app().state.member_admission is MemberAdmission.IMPLICIT_LOCAL


@pytest.mark.asyncio
async def test_a_library_mode_service_requires_the_chain(privacy_app):
    library = create_app(db_infra=privacy_app.infra, redis=privacy_app.redis)
    assert library.state.member_admission is MemberAdmission.CREATOR_CHAIN
    with pytest.raises(ValueError, match="library mode"):
        create_app(
            db_infra=privacy_app.infra,
            redis=privacy_app.redis,
            member_admission=MemberAdmission.IMPLICIT_LOCAL,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("team_id", ["backend:acme.com", "default:local"])
async def test_a_hosted_service_admits_no_chainless_raw_client(hosted_app, team_id):
    team_id = team_id.replace(":", f"-{uuid4().hex[:8]}:", 1)
    response = await raw_connect(hosted_app, team_id)
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "member_chain_required"
    assert await member_rows(hosted_app, team_id) == {
        "teams": 0,
        "agents": 0,
        "workspaces": 0,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("issuer", ["root", "person"])
async def test_a_verified_agent_chain_is_admitted(hosted_app, monkeypatch, issuer):
    team_id = f"backend-{uuid4().hex[:8]}:acme.com"
    key = _make_keypair()
    async with chain_registry(hosted_app, monkeypatch) as (writer, domain):
        chain = (
            root_agent_chain(domain, key[2])
            if issuer == "root"
            else await person_agent_chain(writer, domain, key[2])
        )
        response = await raw_connect(hosted_app, team_id, chain=chain, key=key)
    assert response.status_code == 200, response.text
    assert await member_rows(hosted_app, team_id) == {
        "teams": 1,
        "agents": 1,
        "workspaces": 1,
    }


@pytest.mark.asyncio
async def test_a_chain_for_another_key_is_refused(hosted_app, monkeypatch):
    team_id = f"backend-{uuid4().hex[:8]}:acme.com"
    _, _, other_did_key = _make_keypair()
    async with chain_registry(hosted_app, monkeypatch) as (_, domain):
        response = await raw_connect(
            hosted_app, team_id, chain=root_agent_chain(domain, other_did_key)
        )
    assert response.status_code == 403, response.text
    assert response.json()["detail"] != "member_chain_required"
    assert (await member_rows(hosted_app, team_id))["agents"] == 0


@pytest.mark.asyncio
async def test_unavailable_chain_evidence_is_retryable_and_writes_nothing(
    hosted_app, monkeypatch
):
    team_id = f"backend-{uuid4().hex[:8]}:acme.com"
    key = _make_keypair()
    async with chain_registry(hosted_app, monkeypatch) as (_, domain):

        async def evidence_unavailable(self, *args, **kwargs):
            raise RuntimeError("registry unreachable")

        monkeypatch.setattr(
            CachedRegistryClient, "id_chain_evidence", evidence_unavailable
        )
        response = await raw_connect(
            hosted_app, team_id, chain=root_agent_chain(domain, key[2]), key=key
        )
    assert response.status_code == 503, response.text
    assert response.json()["detail"] == "member_chain_unavailable"
    assert await member_rows(hosted_app, team_id) == {
        "teams": 0,
        "agents": 0,
        "workspaces": 0,
    }


@pytest.mark.asyncio
async def test_a_changed_certificate_of_a_chainless_member_is_not_accepted(
    hosted_app,
):
    """privacy_stack's members were inserted without a chain; a new certificate
    for one of them is a changed-certificate acceptance, which needs the chain."""
    env = hosted_app
    bob = env.actors["bob"]
    team_id = await env.db.fetch_val(
        "SELECT team_id FROM {{tables.agents}} WHERE agent_id = $1", bob.id
    )
    unchanged = await _request_as(env, bob, bob.certificate)
    assert unchanged.status_code == 200, unchanged.text

    reissued = _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            bob.did,
            team_id=team_id,
            alias="bob",
            identity_scope="local",
            certificate_id="privacy-bob-reissued",
        )
    )
    changed = await _request_as(env, bob, reissued)
    assert changed.status_code == 403, changed.text
    assert changed.json()["detail"] == "member_chain_required"
    assert (
        await env.db.fetch_val(
            "SELECT certificate_id FROM {{tables.agents}} WHERE agent_id = $1", bob.id
        )
        == "privacy-bob"
    )


async def _request_as(env, actor, certificate):
    team_id = await env.db.fetch_val(
        "SELECT team_id FROM {{tables.agents}} WHERE agent_id = $1", actor.id
    )
    headers = _signed_request(actor.sk, actor.did, team_id)
    headers["X-AWID-Team-Certificate"] = certificate
    return await env.client.get("/v1/agents", headers=headers)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "team_id, status", [("default:local", 200), ("backend:acme.com", 403)]
)
async def test_a_standalone_service_admits_chainless_only_in_local(
    privacy_app, team_id, status
):
    assert privacy_app.app.state.member_admission is MemberAdmission.IMPLICIT_LOCAL
    team_id = team_id.replace(":", f"-{uuid4().hex[:8]}:", 1)
    response = await raw_connect(privacy_app, team_id)
    assert response.status_code == status, response.text
    assert (await member_rows(privacy_app, team_id))["agents"] == (status == 200)


@pytest.mark.asyncio
async def test_a_standalone_service_keeps_implicit_local_onboarding_only(privacy_app):
    """The writer applies the standalone policy it is given: chainless members
    join a team in the reserved namespace local, and no other."""
    for team_id, admitted in (
        (f"default-{uuid4().hex[:8]}:local", True),
        (f"backend-{uuid4().hex[:8]}:acme.com", False),
    ):
        _, _, team_did_key = _make_keypair()
        _, _, did_key = _make_keypair()
        connect = connect_agent(
            db=privacy_app.db,
            cert_info={
                "team_id": team_id,
                "alias": "alice",
                "did_key": did_key,
                "identity_scope": "local",
                "certificate_id": f"cert-{uuid4().hex}",
            },
            team_did_key=team_did_key,
            hostname="Mac.local",
            workspace_path="/tmp/repo",
            repo_origin="",
            role="developer",
            human_name="",
            agent_type="agent",
            admission=MemberAdmission.IMPLICIT_LOCAL,
        )
        if admitted:
            await connect
            assert (await member_rows(privacy_app, team_id))["agents"] == 1
        else:
            with pytest.raises(Exception) as refused:
                await connect
            assert getattr(refused.value, "code", None) == "member_chain_required"
            assert await member_rows(privacy_app, team_id) == {
                "teams": 0,
                "agents": 0,
                "workspaces": 0,
            }


@pytest.mark.asyncio
async def test_a_direct_writer_call_defaults_to_the_chain(privacy_app):
    team_id = f"default-{uuid4().hex[:8]}:local"
    _, _, team_did_key = _make_keypair()
    _, _, did_key = _make_keypair()
    with pytest.raises(Exception) as refused:
        await connect_agent(
            db=privacy_app.db,
            cert_info={
                "team_id": team_id,
                "alias": "alice",
                "did_key": did_key,
                "identity_scope": "local",
                "certificate_id": f"cert-{uuid4().hex}",
            },
            team_did_key=team_did_key,
            hostname="Mac.local",
            workspace_path="/tmp/repo",
            repo_origin="",
            role="developer",
            human_name="",
            agent_type="agent",
        )
    assert getattr(refused.value, "code", None) == "member_chain_required"
    assert (await member_rows(privacy_app, team_id))["agents"] == 0
