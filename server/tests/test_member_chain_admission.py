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
from awid.identity_observation import IdentityKind
from messaging_actor_support import privacy_actor, register_messaging_actors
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
        admit_members=False,
    ) as env:
        yield env


BODY = json.dumps({"hostname": "Mac.local", "workspace_path": "/tmp/repo"}).encode()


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
async def test_a_legacy_member_without_a_certificate_is_not_admitted_without_the_chain(
    hosted_app,
):
    """privacy_stack's raw rows hold no certificate; accepting a first one for
    such a member is an admission, which needs the chain."""
    env = hosted_app
    bob = env.actors["bob"]
    refused = await _request_as(env, bob, bob.certificate)
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"] == "member_chain_required"
    assert (
        await env.db.fetch_val(
            "SELECT certificate_id FROM {{tables.agents}} WHERE agent_id = $1", bob.id
        )
        is None
    )


@pytest.mark.asyncio
async def test_a_changed_certificate_of_an_admitted_member_needs_the_chain(
    hosted_app,
):
    """A member admitted with its carried chain presents a reissued certificate
    without one: the changed certificate is not accepted."""
    env = hosted_app
    team_id = f"backend-{uuid4().hex[:8]}:example.test"
    bob = (
        await register_messaging_actors(
            env,
            team_id=team_id,
            aliases=("bob",),
            kind=IdentityKind.AGENT,
            local=True,
        )
    )["bob"]
    actor = privacy_actor(bob)
    unchanged = await _request_as(env, actor, bob.certificate)
    assert unchanged.status_code == 200, unchanged.text
    admitted = await env.db.fetch_val(
        "SELECT certificate_id FROM {{tables.agents}} WHERE agent_id = $1", actor.id
    )

    reissued = _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            bob.did_key,
            team_id=team_id,
            alias="bob",
            identity_scope="local",
            certificate_id=f"{admitted}-reissued",
        )
    )
    changed = await _request_as(env, actor, reissued)
    assert changed.status_code == 403, changed.text
    assert changed.json()["detail"] == "member_chain_required"
    assert (
        await env.db.fetch_val(
            "SELECT certificate_id FROM {{tables.agents}} WHERE agent_id = $1", actor.id
        )
        == admitted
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
            human_name="",
            agent_type="agent",
        )
    assert getattr(refused.value, "code", None) == "member_chain_required"
    assert (await member_rows(privacy_app, team_id))["agents"] == 0


def test_the_embedding_paths_never_take_implicit_local():
    import asyncio

    for proof in ("generation", "controller_import"):
        with pytest.raises(ValueError, match="verified member chain"):
            asyncio.run(
                connect_agent(
                    db=None,
                    hostname="",
                    workspace_path="",
                    repo_origin="",
                    human_name="",
                    agent_type="agent",
                    admission=MemberAdmission.IMPLICIT_LOCAL,
                    **{proof: object()},
                )
            )


async def _admitted_member(env, monkeypatch, writer, domain):
    """Connect a new member with a valid root chain; return what it presents."""
    team_sk, _, team_did_key = _make_keypair()
    agent_sk, _, agent_did_key = _make_keypair()
    team_id = f"backend-{uuid4().hex[:8]}:acme.com"
    await _register_controller(env, team_did_key, team_id)
    chain = encode_id_chain_header(root_agent_chain(domain, agent_did_key))

    def certificate(certificate_id):
        return _encode_certificate(
            _make_certificate(
                team_sk,
                team_did_key,
                agent_did_key,
                team_id=team_id,
                alias="alice",
                identity_scope="local",
                certificate_id=certificate_id,
            )
        )

    def headers(certificate_id, body=b"", *, with_chain=True):
        signed = _signed_request(agent_sk, agent_did_key, team_id, body)
        signed["X-AWID-Team-Certificate"] = certificate(certificate_id)
        if with_chain:
            signed["X-AWID-ID-Chain"] = chain
        signed["Content-Type"] = "application/json"
        return signed

    response = await env.client.post(
        "/v1/connect", content=BODY, headers=headers("cert-first", BODY)
    )
    assert response.status_code == 200, response.text
    return team_id, agent_did_key, headers


async def _accepted_certificate(env, team_id, did_key):
    return await env.db.fetch_val(
        "SELECT certificate_id FROM {{tables.agents}} WHERE team_id = $1 AND did_key = $2",
        team_id,
        did_key,
    )


@pytest.mark.asyncio
async def test_a_changed_certificate_needs_live_chain_evidence(hosted_app, monkeypatch):
    env = hosted_app
    async with chain_registry(env, monkeypatch) as (writer, domain):
        team_id, did_key, headers = await _admitted_member(
            env, monkeypatch, writer, domain
        )
        accepted = await env.client.get("/v1/agents", headers=headers("cert-second"))
        assert accepted.status_code == 200, accepted.text
        assert await _accepted_certificate(env, team_id, did_key) == "cert-second"

        async def evidence_unavailable(self, *args, **kwargs):
            raise RuntimeError("registry unreachable")

        monkeypatch.setattr(
            CachedRegistryClient, "id_chain_evidence", evidence_unavailable
        )
        refused = await env.client.get("/v1/agents", headers=headers("cert-third"))
    assert refused.status_code == 503, refused.text
    assert await _accepted_certificate(env, team_id, did_key) == "cert-second"


@pytest.mark.asyncio
async def test_evidence_that_ages_out_during_a_lock_wait_is_not_admitted(
    hosted_app, monkeypatch
):
    import asyncio

    import aweb.member_admission as member_admission

    env = hosted_app
    async with chain_registry(env, monkeypatch) as (writer, domain):
        team_id, did_key, headers = await _admitted_member(
            env, monkeypatch, writer, domain
        )
        async with env.db.transaction() as holder:
            await holder.execute(
                "SELECT 1 FROM {{tables.agents}} WHERE team_id = $1 AND did_key = $2 FOR UPDATE",
                team_id,
                did_key,
            )
            reconnect = asyncio.create_task(
                env.client.post(
                    "/v1/connect", content=BODY, headers=headers("cert-second", BODY)
                )
            )
            await asyncio.sleep(0.5)
            assert not reconnect.done()
            real = member_admission.monotonic
            monkeypatch.setattr(member_admission, "monotonic", lambda: real() + 61)
        response = await reconnect
    assert response.status_code == 503, response.text
    assert response.json()["detail"] == "member_chain_unavailable"
    assert await _accepted_certificate(env, team_id, did_key) == "cert-first"


@pytest.mark.asyncio
@pytest.mark.parametrize("expire", [False, True])
async def test_evidence_that_ages_out_during_the_inbound_policy_wait_is_not_admitted(
    hosted_app, monkeypatch, expire
):
    """A global identity's new membership reads its inbound policy FOR SHARE,
    which can wait on another membership's row. Admission is decided again
    after that wait, before the member write (protocol coordination's probe,
    bdd47fb8); with fresh evidence the same schedule is admitted."""
    import asyncio
    from uuid import UUID

    import aweb.member_admission as member_admission
    from awid.team_certificate import issue_team_certificate
    from messaging_actor_support import admit_messaging_actor
    from test_dashboard_privacy import TEAM

    env = hosted_app
    async with chain_registry(env, monkeypatch) as (writer, domain):
        actor = await admit_messaging_actor(
            env,
            alias="global-probe",
            team_id=TEAM,
            kind=IdentityKind.AGENT,
            chain_namespace=domain,
        )
        team_sk, _, team_did = _make_keypair()
        name = "other-" + uuid4().hex[:12]
        team_id = name + ":example.test"
        await writer.register_team(
            domain="example.test",
            name=name,
            display_name=name,
            team_did_key=team_did,
            visibility="public",
            namespace_controller_signing_key=env.namespace_sk,
        )
        fields, certificate = issue_team_certificate(
            team_id=team_id,
            team_signing_key=team_sk,
            member_did_key=actor.did_key,
            alias="global-probe",
            identity_scope="global",
            member_did_aw=actor.stable_id,
            certificate_id="probe-" + uuid4().hex,
        )
        await writer.register_team_certificate(
            "example.test",
            name,
            team_controller_signing_key=team_sk,
            certificate_id=fields["certificate_id"],
            member_did_key=actor.did_key,
            member_did_aw=actor.stable_id,
            member_address="",
            alias="global-probe",
            identity_scope="global",
            certificate=certificate,
        )
        headers = _signed_request(actor.signing_key, actor.did_key, team_id, BODY)
        headers["X-AWID-Team-Certificate"] = certificate
        headers["Content-Type"] = "application/json"
        async with asyncio.TaskGroup() as tasks:
            async with env.db.transaction() as holder:
                await holder.execute(
                    "SELECT agent_id FROM {{tables.agents}} WHERE agent_id=$1 FOR UPDATE",
                    UUID(actor.agent_id),
                )
                pending = tasks.create_task(
                    env.client.post("/v1/connect", content=BODY, headers=headers)
                )
                async with asyncio.timeout(3):
                    while not await env.db.fetch_val(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE datname=current_database() AND wait_event_type='Lock' "
                        "AND query LIKE '%inbound_mode%' AND query LIKE '%FOR SHARE%'"
                    ):
                        assert not pending.done(), (
                            "the new member never reached the policy-row wait"
                        )
                        await asyncio.sleep(0.01)
                if expire:
                    real = member_admission.monotonic
                    monkeypatch.setattr(
                        member_admission, "monotonic", lambda: real() + 61
                    )
            response = await pending
        counts = await member_rows(env, team_id)
        assert response.status_code == (503 if expire else 200), (response.text, counts)
        if expire:
            assert response.json()["detail"] == "member_chain_unavailable"
            assert counts == {"teams": 0, "agents": 0, "workspaces": 0}
        else:
            assert counts == {"teams": 1, "agents": 1, "workspaces": 1}


@pytest.mark.asyncio
async def test_a_global_member_without_live_evidence_is_not_admitted(
    hosted_app, monkeypatch
):
    from awid.signing import canonical_json_bytes, sign_message
    from datetime import datetime, timezone

    env = hosted_app
    team_sk, _, team_did_key = _make_keypair()
    team_id = f"backend-{uuid4().hex[:8]}:acme.com"
    seed = bytes.fromhex(ALICE["seed_hex"])
    async with chain_registry(env, monkeypatch) as (writer, domain):
        chain = await person_agent_chain(writer, domain, _make_keypair()[2])
        await _register_controller(env, team_did_key, team_id)
        certificate = {
            "version": 1,
            "certificate_id": f"cert-{uuid4().hex}",
            "team_id": team_id,
            "team_did_key": team_did_key,
            "member_did_key": ALICE["did_key"],
            "member_did_aw": ALICE["did_aw"],
            "member_address": "",
            "alias": "alice",
            "identity_scope": "global",
            "issued_at": datetime.now(timezone.utc).isoformat(),
        }
        certificate["signature"] = sign_message(
            team_sk, canonical_json_bytes(certificate)
        )

        async def evidence_unavailable(self, *args, **kwargs):
            raise RuntimeError("registry unreachable")

        monkeypatch.setattr(
            CachedRegistryClient, "id_chain_evidence", evidence_unavailable
        )
        signed = _signed_request(seed, ALICE["did_key"], team_id, BODY)
        signed["X-AWID-Team-Certificate"] = _encode_certificate(certificate)
        signed["X-AWID-ID-Chain"] = encode_id_chain_header(
            {"v": 1, "type": "aweb.id-chain", "certificates": chain["certificates"][:1]}
        )
        signed["Content-Type"] = "application/json"
        response = await env.client.post("/v1/connect", content=BODY, headers=signed)
    assert response.status_code == 503, response.text
    assert await member_rows(env, team_id) == {"teams": 0, "agents": 0, "workspaces": 0}


@pytest.mark.asyncio
async def test_an_admitted_member_is_not_readmitted_on_ordinary_requests(
    hosted_app, monkeypatch
):
    """Admission is a past verification: the admitted member's unchanged
    requests take the ordinary disposition, where omitting a local chain
    continues; only a changed certificate is an admission again."""
    env = hosted_app
    async with chain_registry(env, monkeypatch) as (writer, domain):
        team_id, did_key, headers = await _admitted_member(
            env, monkeypatch, writer, domain
        )
        ordinary = await env.client.get(
            "/v1/agents", headers=headers("cert-first", with_chain=False)
        )
        assert ordinary.status_code == 200, ordinary.text
        readmission = await env.client.get(
            "/v1/agents", headers=headers("cert-second", with_chain=False)
        )
    assert readmission.status_code == 403, readmission.text
    assert readmission.json()["detail"] == "member_chain_required"
    assert await _accepted_certificate(env, team_id, did_key) == "cert-first"
