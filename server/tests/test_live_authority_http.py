"""An act that creates authority decides on live registry evidence.

docs/team-auth-envelope-v2.md, "Ordinary member standing": connect, grant
mint, app installation and approval use a live check with the owners of the
facts they rely on at each decision. The evidence is read live, not from the
server's cached revocation window, and it must still be within its age bound
at the act's final locked use.
"""

import asyncio
import base64
import json

import httpx
from request_signing import team_auth
import pytest
import pytest_asyncio
from awid.did import did_from_public_key
from awid.registry import CachedRegistryClient
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from nacl.signing import SigningKey
from team_request_support import _team_request
from test_dashboard_privacy import TEAM
from test_app_manifest_fetch import origin as origin
from test_dashboard_privacy import registered_privacy_app as registered_privacy_app

import aweb.live_authority as live_authority

__all__ = ["origin", "registered_privacy_app"]


@pytest_asyncio.fixture
async def live(registered_privacy_app):
    """The server reads through a Redis-cached registry client; the test writes
    through the plain client, so no write invalidates the server's cache."""
    env = registered_privacy_app
    writer = env.app.state.awid_registry_client
    env.app.state.awid_registry_client = CachedRegistryClient(
        writer.registry_url,
        env.redis,
        transport=writer.transport,
        service_token=writer.service_token,
        domain_verifier=writer.domain_verifier,
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )
    env.writer = writer
    return env


def _certificate_id(actor) -> str:
    return json.loads(base64.b64decode(actor.certificate))["certificate_id"]


async def _revoke(env, alias):
    name, domain = TEAM.split(":", 1)
    await env.writer.revoke_team_certificate(
        domain,
        name,
        team_controller_signing_key=env.team_sk,
        certificate_id=_certificate_id(env.actors[alias]),
    )


def _grant_body():
    key = SigningKey.generate()
    return {
        "grant_did_key": did_from_public_key(bytes(key.verify_key)),
        "scopes": ["mail.read"],
        "ttl_seconds": 600,
    }


async def _mint(env, alias, body):
    return await _team_request(env, alias, "POST", "/v1/identity-grants", body)


async def _grants(env, body) -> int:
    return await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.identity_session_grants}} "
        "WHERE grant_did_key=$1",
        body["grant_did_key"],
    )


async def _warm(env, alias):
    """An ordinary request: admitted through the cached revocation list."""
    roster = await _team_request(env, alias, "GET", "/v1/agents")
    assert roster.status_code == 200, roster.text


async def _wait_until_blocked_on_a_lock(env):
    for _ in range(200):
        waiting = await env.db.fetch_val(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
            "AND datname = current_database()"
        )
        if waiting:
            return
        await asyncio.sleep(0.025)
    raise AssertionError("the writer never waited on the held lock")


def _age_live_evidence(monkeypatch, by=live_authority.LIVE_AUTHORITY_MAX_AGE_SECONDS):
    """Advance the live-evidence clock; the signed request stays valid."""
    real = live_authority.elapsed
    monkeypatch.setattr(live_authority, "elapsed", lambda: real() + by)


@pytest.mark.parametrize(
    ("age", "current"),
    [
        (0.0, True),
        (live_authority.LIVE_AUTHORITY_MAX_AGE_SECONDS - 0.001, True),
        (live_authority.LIVE_AUTHORITY_MAX_AGE_SECONDS, False),
        (live_authority.LIVE_AUTHORITY_MAX_AGE_SECONDS + 1, False),
        (-1.0, False),
        (float("nan"), False),
    ],
    ids=["fresh", "under-bound", "at-bound", "over-bound", "clock-back", "no-clock"],
)
def test_evidence_is_current_only_while_provably_younger_than_the_bound(
    monkeypatch, age, current
):
    from fastapi import HTTPException

    observed = live_authority.LiveAuthority(
        team_id=TEAM,
        did_key="did:key:z6Mkexample",
        certificate_id="certificate",
        team_did_key="did:key:z6Mkteam",
        did_aw="",
        address="",
        acquired_at=100.0,
    )
    monkeypatch.setattr(live_authority, "elapsed", lambda: 100.0 + age)
    if current:
        observed.require_current()
    else:
        with pytest.raises(HTTPException) as refused:
            observed.require_current()
        assert refused.value.status_code == 503
        assert refused.value.detail == "live_authority_expired"


@pytest.mark.asyncio
async def test_a_member_in_good_standing_mints_a_grant(live):
    env = live
    await _warm(env, "alice")
    body = _grant_body()
    minted = await _mint(env, "alice", body)
    assert minted.status_code == 200, minted.text
    assert await _grants(env, body) == 1


@pytest.mark.asyncio
async def test_mint_is_refused_as_soon_as_the_registry_accepts_the_revocation(live):
    env = live
    await _warm(env, "alice")
    await _revoke(env, "alice")
    # The server's cached list still admits ordinary requests: the cache was
    # warm and nothing invalidated it.
    await _warm(env, "alice")
    body = _grant_body()
    refused = await _mint(env, "alice", body)
    assert refused.status_code == 401, refused.text
    assert refused.json()["detail"]["code"] == "certificate_revoked"
    assert await _grants(env, body) == 0


@pytest.mark.asyncio
async def test_mint_refuses_when_the_registry_cannot_answer_live(live):
    env = live
    await _warm(env, "alice")

    client = env.app.state.awid_registry_client
    cached = client.get_team_revocations_for_certificates

    async def live_reads_unavailable(domain, name, certificate_ids, *, fresh=False):
        if fresh:
            raise httpx.ConnectError("registry unreachable")
        return await cached(domain, name, certificate_ids, fresh=fresh)

    object.__setattr__(
        client, "get_team_revocations_for_certificates", live_reads_unavailable
    )
    # Ordinary admission keeps its cached window through the outage.
    await _warm(env, "alice")
    body = _grant_body()
    refused = await _mint(env, "alice", body)
    assert refused.status_code == 503, refused.text
    assert await _grants(env, body) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("wait", "aged"),
    [
        (None, False),
        (live_authority.LIVE_AUTHORITY_MAX_AGE_SECONDS - 1, False),
        (live_authority.LIVE_AUTHORITY_MAX_AGE_SECONDS, True),
    ],
    ids=["current", "under-bound", "at-bound"],
)
async def test_mint_decides_on_evidence_still_current_after_its_lock_wait(
    live, monkeypatch, wait, aged
):
    env = live
    body = _grant_body()
    async with env.db.transaction() as holder:
        await holder.fetch_val(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            f"identity-grant:{body['grant_did_key']}",
        )
        waiting = asyncio.create_task(_mint(env, "alice", body))
        await _wait_until_blocked_on_a_lock(env)
        if wait is not None:
            _age_live_evidence(monkeypatch, by=wait)
    result = await waiting
    if aged:
        assert result.status_code == 503, result.text
        assert result.json()["detail"] == "live_authority_expired"
        assert await _grants(env, body) == 0
    else:
        assert result.status_code == 200, result.text
        assert await _grants(env, body) == 1


async def _connect(env, alias, hostname):
    body = {
        "hostname": hostname,
        "workspace_path": f"/work/{alias}",
        "repo_origin": "",
        "human_name": alias,
        "agent_type": "agent",
    }
    return await _team_request(env, alias, "POST", "/v1/connect", body)


async def _connected_from(env, alias, hostname) -> int:
    return await env.db.fetch_val(
        "SELECT count(*) FROM {{tables.workspaces}} w "
        "JOIN {{tables.agents}} a USING (agent_id) "
        "WHERE a.did_key=$1 AND w.hostname=$2",
        env.actors[alias].did,
        hostname,
    )


async def _member(env, identity):
    """A connected member through either identity evidence path."""
    if identity == "local":
        return "alice"
    from test_current_member_selector_surfaces import _admit

    await _admit(env, "gina", global_identity=True)
    return "gina"


@pytest.mark.asyncio
@pytest.mark.parametrize("identity", ["local", "global"])
async def test_a_member_in_good_standing_reconnects(live, identity):
    env = live
    alias = await _member(env, identity)
    await _warm(env, alias)
    connected = await _connect(env, alias, "current-host")
    assert connected.status_code == 200, connected.text
    assert await _connected_from(env, alias, "current-host") == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("identity", ["local", "global"])
async def test_connect_is_refused_as_soon_as_the_registry_accepts_the_revocation(
    live, identity
):
    env = live
    alias = await _member(env, identity)
    await _warm(env, alias)
    await _revoke(env, alias)
    await _warm(env, alias)
    refused = await _connect(env, alias, "revoked-host")
    assert refused.status_code == 401, refused.text
    assert refused.json()["detail"]["code"] == "certificate_revoked"
    assert await _connected_from(env, alias, "revoked-host") == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("aged", [False, True], ids=["current", "aged"])
async def test_connect_decides_on_evidence_still_current_after_its_lock_wait(
    live, monkeypatch, aged
):
    env = live
    actor = env.actors["alice"]
    async with env.db.transaction() as holder:
        await holder.fetch_one(
            "SELECT 1 FROM {{tables.agents}} WHERE agent_id=$1 FOR UPDATE", actor.id
        )
        waiting = asyncio.create_task(_connect(env, "alice", "waited-host"))
        await _wait_until_blocked_on_a_lock(env)
        if aged:
            _age_live_evidence(monkeypatch)
    result = await waiting
    if aged:
        assert result.status_code == 503, result.text
        assert result.json()["detail"] == "live_authority_expired"
        assert await _connected_from(env, "alice", "waited-host") == 0
    else:
        assert result.status_code == 200, result.text
        assert await _connected_from(env, "alice", "waited-host") == 1


@pytest_asyncio.fixture
async def apps(live, origin):
    """alice is an install admin; the app's manifest is served by a real origin."""
    from aweb.install_admins import grant_install_admin_on
    from test_app_manifest_fetch import digest

    env = live
    env.app.state.manifest_fetcher = origin.fetcher
    async with env.db.transaction() as tx:
        await grant_install_admin_on(
            tx, team_id=TEAM, principal_did=env.actors["alice"].did, role="admin"
        )
    data = origin.manifest()
    origin.publish(data)
    env.pin = {
        "app_id": "fixture",
        "origin": origin.url,
        "digest": digest(data),
        "granted_scopes": ["fixture:read"],
    }
    env.origin = origin
    return env


async def _install(env):
    return await _team_request(env, "alice", "POST", "/v1/apps/install", env.pin)


async def _installs(env) -> int:
    return await env.db.fetch_val("SELECT count(*) FROM {{tables.team_app_installs}}")


async def _requested(env) -> str:
    created = await _team_request(
        env,
        "bob",
        "POST",
        "/v1/apps/requests",
        {
            "app_id": env.pin["app_id"],
            "origin": env.pin["origin"],
            "digest": env.pin["digest"],
            "requested_scopes": env.pin["granted_scopes"],
        },
    )
    assert created.status_code == 201, created.text
    return created.json()["request_id"]


async def _approve(env, request_id, **fields):
    return await _team_request(
        env,
        "alice",
        "POST",
        f"/v1/apps/requests/{request_id}/approve",
        {"granted_scopes": env.pin["granted_scopes"], **fields},
    )


async def _request_state(env, request_id) -> str:
    return await env.db.fetch_val(
        "SELECT state FROM {{tables.app_installation_requests}} WHERE request_id=$1",
        request_id,
    )


@pytest.mark.asyncio
async def test_an_install_admin_in_good_standing_installs_and_approves(apps):
    env = apps
    await _warm(env, "alice")
    installed = await _install(env)
    assert installed.status_code == 200, installed.text
    request_id = await _requested(env)
    approved = await _approve(
        env, request_id, expected_generation=installed.json()["generation"]
    )
    assert approved.status_code == 200, approved.text
    assert await _request_state(env, request_id) == "approved"


@pytest.mark.asyncio
async def test_install_and_approval_are_refused_once_the_registry_accepts_the_revocation(
    apps,
):
    env = apps
    request_id = await _requested(env)
    await _warm(env, "alice")
    await _revoke(env, "alice")
    await _warm(env, "alice")
    installed = await _install(env)
    approved = await _approve(env, request_id)
    for refused in (installed, approved):
        assert refused.status_code == 401, refused.text
        assert refused.json()["detail"]["code"] == "certificate_revoked"
    assert await _installs(env) == 0
    assert await _request_state(env, request_id) == "pending"


@pytest.mark.asyncio
async def test_the_manifest_fetch_does_not_spend_the_evidence_bound(apps, monkeypatch):
    """Install reads its evidence live again after the fetch, for the same subject."""
    env = apps
    fetcher = env.origin.fetcher

    class SlowFetcher:
        async def fetch(self, *args, **kwargs):
            fetched = await fetcher.fetch(  # nonliteral-call: HTTP, not SQL
                *args, **kwargs
            )
            _age_live_evidence(monkeypatch)
            return fetched

    env.app.state.manifest_fetcher = SlowFetcher()
    installed = await _install(env)
    assert installed.status_code == 200, installed.text
    assert await _installs(env) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("aged", [False, True], ids=["current", "aged"])
async def test_install_decides_on_evidence_still_current_after_its_lock_wait(
    apps, monkeypatch, aged
):
    env = apps
    async with env.db.transaction() as holder:
        await holder.fetch_val(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            f"aweb.installation:{TEAM}:fixture",
        )
        waiting = asyncio.create_task(_install(env))
        await _wait_until_blocked_on_a_lock(env)
        if aged:
            _age_live_evidence(monkeypatch)
    result = await waiting
    if aged:
        assert result.status_code == 503, result.text
        assert result.json()["detail"] == "live_authority_expired"
        assert await _installs(env) == 0
    else:
        assert result.status_code == 200, result.text
        assert await _installs(env) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("aged", [False, True], ids=["current", "aged"])
async def test_approval_decides_on_evidence_still_current_after_the_request_lock(
    apps, monkeypatch, aged
):
    """The request row lock is taken inside the writer, after the route's own
    installation lock: the decision must come after it."""
    env = apps
    request_id = await _requested(env)
    async with env.db.transaction() as holder:
        await holder.fetch_one(
            "SELECT 1 FROM {{tables.app_installation_requests}} "
            "WHERE request_id=$1 FOR UPDATE",
            request_id,
        )
        waiting = asyncio.create_task(_approve(env, request_id))
        await _wait_until_blocked_on_a_lock(env)
        if aged:
            _age_live_evidence(monkeypatch)
    result = await waiting
    if aged:
        assert result.status_code == 503, result.text
        assert result.json()["detail"] == "live_authority_expired"
        assert await _installs(env) == 0
        assert await _request_state(env, request_id) == "pending"
    else:
        assert result.status_code == 200, result.text
        assert await _request_state(env, request_id) == "approved"


@pytest.mark.asyncio
async def test_other_live_lane_acts_read_revocation_live_while_ordinary_requests_keep_the_cache(
    apps,
):
    """The shared live dependency also serves decline, uninstall and the
    identity-wide inbound-mode write; each keeps its own authority owner and
    now sees an accepted revocation at once."""
    env = apps
    installed = await _install(env)
    assert installed.status_code == 200, installed.text
    request_id = await _requested(env)
    await _warm(env, "alice")
    await _revoke(env, "alice")
    await _warm(env, "alice")
    acts = {
        "decline": ("POST", f"/v1/apps/requests/{request_id}/decline", None),
        "uninstall": (
            "POST",
            "/v1/apps/fixture/uninstall",
            {"expected_generation": installed.json()["generation"]},
        ),
        "inbound-mode": (
            "PATCH",
            "/v1/agents/me/inbound-mode",
            {"inbound_mode": "open"},
        ),
    }
    for act, (method, path, body) in acts.items():
        refused = await _team_request(env, "alice", method, path, body)
        assert refused.status_code == 401, (act, refused.text)
        assert refused.json()["detail"]["code"] == "certificate_revoked", act
    assert await _request_state(env, request_id) == "pending"
    assert (
        await env.db.fetch_val("SELECT state FROM {{tables.team_app_installs}}")
        == "active"
    )


ID_STATUS_PATH = "/v1/id-certificates/status"


@pytest_asyncio.fixture
async def enrolled(live):
    """A global agent enrolled in its namespace's ID tree, its chain status
    warm in the server's cache from an ordinary request."""
    from awid.identity_observation import IdentityKind
    from messaging_actor_support import admit_messaging_actor, privacy_actor

    env = live
    authority = env.registry.namespace_authority
    object.__setattr__(
        env.app.state.awid_registry_client, "_domain_verifier", authority
    )
    object.__setattr__(env.writer, "_domain_verifier", authority)
    member = await admit_messaging_actor(
        env, alias="chained", team_id=TEAM, kind=IdentityKind.AGENT
    )
    env.actors["chained"] = privacy_actor(member)
    env.member = member
    await _warm(env, "chained")
    return env


async def _revoke_id_certificate(env):
    from awid.identity_observation import (
        observe_identity_binding,
        observe_identity_kind,
    )
    from test_id_chain_request_auth import _fixture_signer

    member = env.member
    binding = await observe_identity_binding(
        env.writer, did_aw=member.stable_id, did_key=member.did_key
    )
    head = await env.registry_db.fetch_val(
        "SELECT certificate_id FROM {{tables.id_certificates}} "
        "WHERE id=$1 ORDER BY registered_at DESC LIMIT 1",
        member.stable_id,
    )
    await env.writer.revoke_id_certificate(
        binding.id_tree.domain,
        member.stable_id,
        signer=_fixture_signer("root"),
        expected_head=head,
    )
    observed = await observe_identity_kind(env.writer, binding)
    assert observed.result["identity_valid"] is False, observed.result


async def _connect_recording_reads(env, hostname):
    from messaging_actor_support import record_registry_requests

    with record_registry_requests(env) as reads:
        response = await _connect(env, "chained", hostname)
    return response, [path for _method, path in reads]


@pytest.mark.asyncio
async def test_an_enrolled_member_connects_on_a_live_chain_status_read(enrolled):
    env = enrolled
    response, reads = await _connect_recording_reads(env, "enrolled-host")
    assert response.status_code == 200, response.text
    assert await _connected_from(env, "chained", "enrolled-host") == 1
    # The warm cached status is not reused: connect asks the registry.
    assert ID_STATUS_PATH in reads, reads


@pytest.mark.asyncio
async def test_connect_is_refused_once_the_registry_accepts_an_id_certificate_revocation(
    enrolled,
):
    env = enrolled
    await _revoke_id_certificate(env)
    # Ordinary requests still reuse the warm cached chain status.
    await _warm(env, "chained")
    response, reads = await _connect_recording_reads(env, "id-revoked-host")
    assert response.status_code == 403, response.text
    assert ID_STATUS_PATH in reads, reads
    assert await _connected_from(env, "chained", "id-revoked-host") == 0


@pytest.mark.asyncio
async def test_connect_refuses_when_the_live_chain_status_cannot_be_read(enrolled):
    env = enrolled
    client = env.app.state.awid_registry_client

    async def unavailable(*args, **kwargs):
        raise httpx.ConnectError("registry unreachable")

    object.__setattr__(client, "fetch_id_certificate_status", unavailable)
    # The warm cached status still serves ordinary requests.
    await _warm(env, "chained")
    response = await _connect(env, "chained", "unavailable-host")
    assert response.status_code == 503, response.text
    assert await _connected_from(env, "chained", "unavailable-host") == 0


async def _connect_with_its_chain(env, hostname):
    """The member connects presenting its registered chain, as `aweb` does."""
    from awid.id_certificates import encode_id_chain_header
    from messaging_actor_support import record_registry_requests

    signed = await env.registry_db.fetch_val(
        "SELECT signed_json FROM {{tables.id_certificates}} "
        "WHERE id=$1 ORDER BY registered_at DESC LIMIT 1",
        env.member.stable_id,
    )
    chain = {"v": 1, "type": "aweb.id-chain", "certificates": [json.loads(signed)]}
    body = json.dumps(
        {
            "hostname": hostname,
            "workspace_path": "/work/chained",
            "repo_origin": "",
            "human_name": "chained",
            "agent_type": "agent",
        }
    ).encode()
    actor = env.actors["chained"]
    auth = team_auth(actor.sk, actor.did, TEAM, actor.certificate)
    with record_registry_requests(env) as reads:
        response = await env.client.request(
            "POST",
            "/v1/connect",
            content=body,
            auth=auth,
            headers={
                "Content-Type": "application/json",
                "X-AWID-ID-Chain": encode_id_chain_header(chain),
            },
        )
    return response, [path for _method, path in reads]


@pytest.mark.asyncio
async def test_a_presented_chain_costs_one_live_status_read(enrolled):
    """Choosing the registry and verifying the chain are one decision."""
    env = enrolled
    response, reads = await _connect_with_its_chain(env, "chain-host")
    assert response.status_code == 200, response.text
    assert reads.count(ID_STATUS_PATH) == 1, reads


@pytest.mark.asyncio
async def test_a_presented_chain_revoked_since_the_warm_read_is_refused(enrolled):
    env = enrolled
    await _revoke_id_certificate(env)
    response, reads = await _connect_with_its_chain(env, "chain-revoked-host")
    assert response.status_code == 403, response.text
    assert reads.count(ID_STATUS_PATH) == 1, reads
    assert await _connected_from(env, "chained", "chain-revoked-host") == 0


@pytest.mark.asyncio
async def test_each_decision_reads_the_status_again(enrolled):
    """The read serves its own decision only: a revocation right after an
    accepted connect refuses the next one."""
    env = enrolled
    accepted, _ = await _connect_with_its_chain(env, "before-host")
    assert accepted.status_code == 200, accepted.text
    await _revoke_id_certificate(env)
    refused, reads = await _connect_with_its_chain(env, "after-host")
    assert refused.status_code == 403, refused.text
    assert ID_STATUS_PATH in reads, reads
