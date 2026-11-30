"""Identity attribution through real AWID, HTTP, PostgreSQL and Redis."""

from __future__ import annotations

import json
import base64
import hashlib
from datetime import datetime, timezone
from uuid import uuid4

import pytest
import pytest_asyncio

from awid.address_names import address_name_key
from awid.did import stable_id_from_did_key
from awid.registry import CachedRegistryClient
from awid.signing import canonical_json_bytes, sign_message
from awid.team_certificate import decode_team_certificate
from nacl.signing import SigningKey
from messaging_actor_support import (
    admit_fixture_member,
    answer_namespace_authority_from,
    register_creator_chain,
    admit_messaging_actor,
    privacy_actor,
    register_messaging_team,
)
from test_cli_never_grants import registry_listener
from test_dashboard_privacy import TEAM, privacy_stack
from test_dashboard_privacy import cloned_privacy_app as privacy_app
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _signed_identity_headers,
    _signed_team_headers,
)
from awid.identity_observation import IdentityKind
from member_rows import member_name_prefix

__all__ = ["privacy_app"]


async def request(
    env, actor, method, path, payload=None, *, certificate=None, did_aw=None
):
    body = json.dumps(payload).encode() if payload is not None else b""
    if did_aw is not None:
        headers = _signed_identity_headers(actor.sk, actor.did, did_aw, body)
    else:
        headers = _signed_team_headers(
            actor.sk, actor.did, TEAM, certificate or actor.certificate, body
        )
    return await env.client.request(
        method,
        path,
        content=body,
        headers={**headers, "Content-Type": "application/json"},
    )


def certificate(env, actor, did_aw="", address=""):
    return _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            actor.did,
            team_id=TEAM,
            alias="bob",
            identity_scope="global",
            member_did_aw=did_aw,
            member_address=address,
            certificate_id="identity-binding-bob",
        )
    )


async def register(env, registry, actor, name="bob", *, kind):
    """Register the actor's DID and address; kind is its explicit creator chain,
    as in admit_messaging_actor (AGENT registers the root-issued chain)."""
    identity = await registry.register_did(actor.did, actor.sk)
    if kind is not IdentityKind.UNKNOWN:
        await register_creator_chain(
            env, kind=kind, stable_id=identity.did_aw, key=SigningKey(actor.sk)
        )
    # Namespace/address provisioning is fixture data; all resolution and DID
    # registration/rotation run through the actual AWID HTTP service.
    namespace = await env.registry_db.fetch_one(
        "INSERT INTO {{tables.dns_namespaces}} (domain, controller_did, verification_status) "
        "VALUES ('identity.test', $1, 'verified') RETURNING namespace_id",
        env.team_did,
    )
    await env.registry_db.execute(
        "INSERT INTO {{tables.public_addresses}} (namespace_id, name, name_key, did_aw) VALUES ($1, $2, $3, $4)",
        namespace["namespace_id"],
        name,
        address_name_key(name),
        identity.did_aw,
    )
    return identity.did_aw, f"identity.test/{name}"


@pytest.mark.asyncio
@pytest.mark.parametrize("claim", ["other_identity", "other_address"])
async def test_connect_refuses_inconsistent_identity_claims_without_writes(
    privacy_app, claim
):
    env = privacy_app
    bob, alice = env.actors["bob"], env.actors["alice"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable, address = await register(env, registry, alice, kind=IdentityKind.AGENT)
        if claim == "other_address":
            stable = (await registry.register_did(bob.did, bob.sk)).did_aw
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        result = await request(
            env,
            bob,
            "POST",
            "/v1/connect",
            {},
            certificate=certificate(env, bob, stable, address),
        )
        assert result.status_code == 403, result.text
        assert result.json()["detail"] == "identity_binding_mismatch"
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )


@pytest.mark.asyncio
async def test_verified_identity_connects_and_receives_mail(privacy_app):
    env = privacy_app
    bob, alice = env.actors["bob"], env.actors["alice"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        await admit_fixture_member(env, alice, team_id=TEAM)
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        bob.certificate = certificate(env, bob, stable, address)
        connected = await request(env, bob, "POST", "/v1/connect", {})
        assert connected.status_code == 200, connected.text
        row = await env.db.fetch_one(
            "SELECT * FROM {{tables.agents}} WHERE agent_id=$1", bob.id
        )
        assert (row["did_aw"], row["address"], row["did_aw_verified_key"]) == (
            stable,
            address,
            bob.did,
        )
        sent = await request(
            env,
            alice,
            "POST",
            "/v1/messages",
            {"to_did": stable, "subject": "hello", "body": "hello"},
        )
        assert sent.status_code == 200, sent.text
        received = await request(
            env, bob, "GET", f"/v1/messages/{sent.json()['message_id']}"
        )
        assert received.status_code == 200, received.text


@pytest.mark.asyncio
async def test_a_self_derived_identity_is_not_admitted_without_a_creator_chain(
    privacy_app, caplog
):
    """Definitive registry absence establishes a self-derived binding at the
    identity-binding layer (test_id_chain_request_auth's self_derived binding and
    verify_pending_identity_bindings' count), but member admission needs a
    creator chain: the unregistered global identity is refused and nothing is
    written, including to its seeded row (docs/id-certificates.md:924-937)."""
    env = privacy_app
    bob = env.actors["bob"]
    stable = stable_id_from_did_key(bob.did)
    async with registry_listener(env, answer_from=env.registry):
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        bob.certificate = certificate(env, bob, stable)
        with caplog.at_level("WARNING", logger="aweb.member_admission"):
            refused = await request(env, bob, "POST", "/v1/connect", {})
        assert refused.status_code == 403, refused.text
        assert refused.json()["detail"] == "member_chain_required"
        assert "reason=unregistered_identity" in caplog.text
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        other = env.actors["alice"]
        forged = _encode_certificate(
            _make_certificate(
                env.team_sk,
                env.team_did,
                other.did,
                team_id=TEAM,
                alias="alice",
                member_did_aw=stable,
                identity_scope="global",
            )
        )
        refused = await request(
            env, other, "POST", "/v1/connect", {}, certificate=forged
        )
        assert refused.status_code == 403, refused.text
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("projection_transition", ["new", "migrated"])
async def test_rotation_requires_current_key_and_preserves_multi_team_identity(
    privacy_app, projection_transition
):
    env = privacy_app
    bob = env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable = (await registry.register_did(bob.did, bob.sk)).did_aw
        new_sk, _, new_did = _make_keypair()
        await registry.rotate_key(stable, new_did, bob.sk, new_sk)
        # Self-derivation is not a fallback for a registered, rotated identity.
        refused = await request(
            env,
            bob,
            "POST",
            "/v1/connect",
            {},
            certificate=certificate(env, bob, stable),
        )
        assert refused.status_code == 403, refused.text
        bob.sk, bob.did = new_sk, new_did
        await register_creator_chain(
            env, kind=IdentityKind.AGENT, stable_id=stable, key=SigningKey(new_sk)
        )
        bob.certificate = certificate(env, bob, stable)
        # A fresh current-key projection may join the same identity in each
        # team, while the old key projection cannot acquire current authority.
        if projection_transition == "new":
            await env.db.execute(
                "UPDATE {{tables.workspaces}} SET deleted_at=NOW() WHERE agent_id=$1",
                bob.id,
            )
            await env.db.execute(
                "UPDATE {{tables.agents}} SET deleted_at=NOW() WHERE agent_id=$1",
                bob.id,
            )
        else:
            await env.db.execute(
                "UPDATE {{tables.agents}} SET did_key=$1 WHERE agent_id=$2",
                bob.did,
                bob.id,
            )
        first = await request(env, bob, "POST", "/v1/connect", {})
        assert first.status_code == 200, first.text
        second_team = f"second-{uuid4().hex[:8]}:example.test"
        await env.registry_db.execute(
            "INSERT INTO {{tables.teams}} (domain,name,team_did_key,visibility) VALUES ('example.test',$1,$2,'public')",
            second_team.split(":")[0],
            env.team_did,
        )
        cert = _encode_certificate(
            _make_certificate(
                env.team_sk,
                env.team_did,
                bob.did,
                team_id=second_team,
                alias="bob",
                member_did_aw=stable,
                identity_scope="global",
            )
        )
        body = b"{}"
        headers = _signed_team_headers(bob.sk, bob.did, second_team, cert, body)
        second = await env.client.post(
            "/v1/connect",
            content=body,
            headers={**headers, "Content-Type": "application/json"},
        )
        assert second.status_code == 200, second.text
        rows = await env.db.fetch_all(
            "SELECT did_aw_verified_key FROM {{tables.agents}} WHERE did_aw=$1 AND deleted_at IS NULL",
            stable,
        )
        assert len(rows) == 2 and all(
            row["did_aw_verified_key"] == bob.did for row in rows
        )
        identity_inbox = await request(
            env, bob, "GET", "/v1/messages/inbox", did_aw=stable
        )
        assert identity_inbox.status_code == 200, identity_inbox.text


@pytest.mark.asyncio
async def test_old_projections_require_verification_before_stable_resolution(
    privacy_app,
):
    from aweb.messaging.messages import resolve_agent_by_did
    from aweb.federation.delivery import _lock_current_recipient
    from aweb.federation.envelope import FederationEnvelope
    from awid.federation_errors import FederationAuthorityError
    from aweb.messaging.chat import resolve_agent_by_did as resolve_chat

    env = privacy_app
    bob = env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        await env.db.execute(
            "UPDATE {{tables.agents}} SET did_aw=$1,address=$2 WHERE agent_id=$3",
            stable,
            address,
            bob.id,
        )
        envelope = FederationEnvelope(
            type="mail",
            sender_did_aw=stable_id_from_did_key(env.actors["alice"].did),
            sender_current_did_key=env.actors["alice"].did,
            target_did_aw=stable,
            target_current_did_key=bob.did,
            target_address=address,
            target_delivery_origin=str(env.client.base_url).rstrip("/"),
            message_id=str(uuid4()),
            timestamp=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            signed_payload="{}",
            body="hello",
        )
        async with env.db.transaction() as tx:
            with pytest.raises(FederationAuthorityError):
                await _lock_current_recipient(
                    tx, envelope=envelope, recipient={"agent_id": bob.id}
                )
        other_team = f"other-{uuid4().hex[:8]}:identity.test"
        _, _, other_key = _make_keypair()
        await env.db.execute(
            "INSERT INTO {{tables.teams}} (team_id,namespace,team_name,team_did_key) VALUES ($1,'identity.test','other',$2)",
            other_team,
            env.team_did,
        )
        await env.db.execute(
            "INSERT INTO {{tables.agents}} (team_id,did_key,did_aw,address,alias,identity_scope,inbound_mode, name_prefix) "
            "VALUES ($1,$2,$3,$4,'other','global','open', $5)",
            other_team,
            other_key,
            stable,
            address,
            member_name_prefix("other"),
        )
        assert await resolve_agent_by_did(env.infra, stable) is None
        assert await resolve_chat(env.infra, stable) is None
        assert await resolve_agent_by_did(env.infra, bob.did) is not None
        bob.certificate = certificate(env, bob, stable, address)
        authenticated = await request(env, bob, "GET", "/v1/team")
        assert authenticated.status_code == 200, authenticated.text
        assert (await resolve_agent_by_did(env.infra, stable))["agent_id"] == bob.id
        from aweb.member_team_key import current_member_team_ids_for_identities
        from aweb.identity_metadata import lookup_identity_metadata_by_did

        (member_teams,) = await current_member_team_ids_for_identities(
            env.infra, [stable, bob.did], registry_client=registry
        )
        assert TEAM in member_teams
        assert other_team not in member_teams
        metadata = await lookup_identity_metadata_by_did(env.infra, [other_key])
        assert not metadata[other_key].get("stable_id")
        assert not metadata[other_key].get("address")

        async with env.db.transaction() as tx:
            # The verified projection supplies the target facts after this
            # request authenticated them; a row ID alone grants no identity.
            current = await _lock_current_recipient(
                tx,
                envelope=envelope,
                recipient=await resolve_agent_by_did(env.infra, stable),
            )
            assert current.recipient["did_aw"] == stable


@pytest.mark.asyncio
async def test_registry_outage_does_not_provision_or_use_self_derivation(privacy_app):
    env = privacy_app
    bob = env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (_, origin):
        cached = CachedRegistryClient(origin, env.redis)
        await cached.get_team_public_key("example.test", TEAM.split(":")[0])
        await cached.get_team_revocations("example.test", TEAM.split(":")[0])
    # Stop the actual listener after warming only team facts. Identity reads
    # must fail closed rather than infer registry absence from a connection error.
    existing = env.app.state.awid_registry_client
    env.app.state.awid_registry_client = cached
    try:
        stable = stable_id_from_did_key(bob.did)
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        result = await request(
            env,
            bob,
            "POST",
            "/v1/connect",
            {},
            certificate=certificate(env, bob, stable),
        )
        assert result.status_code == 503, result.text
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
    finally:
        env.app.state.awid_registry_client = existing
        await cached.aclose()


@pytest.mark.asyncio
async def test_identity_and_grant_auth_recheck_the_subject_binding(privacy_app):
    env = privacy_app
    bob = env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        await admit_fixture_member(env, env.actors["alice"], team_id=TEAM)
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        bob.certificate = certificate(env, bob, stable, address)
        connected = await request(env, bob, "POST", "/v1/connect", {})
        assert connected.status_code == 200, connected.text
        grant_sk, _, grant_did = _make_keypair()
        minted = await request(
            env,
            bob,
            "POST",
            "/v1/identity-grants",
            {
                "grant_did_key": grant_did,
                "scopes": ["mail.read"],
                "ttl_seconds": 3600,
            },
        )
        assert minted.status_code == 200, minted.text
        grant_id = minted.json()["grant_id"]
        sent = await request(
            env,
            env.actors["alice"],
            "POST",
            "/v1/messages",
            {
                "to_did": stable,
                "subject": "hello",
                "body": "hello",
            },
        )
        assert sent.status_code == 200, sent.text
        path = f"/v1/messages/{sent.json()['message_id']}"

        async def grant_read():
            timestamp = datetime.now(timezone.utc).isoformat()
            payload = canonical_json_bytes(
                dict(
                    v=1,
                    auth="identity-grant",
                    method="GET",
                    path=path,
                    grant_id=grant_id,
                    body_sha256=hashlib.sha256(b"").hexdigest(),
                    timestamp=timestamp,
                    aud=str(env.client.base_url).rstrip("/"),
                )
            )
            return await env.client.get(
                path,
                headers={
                    "Authorization": f"AWEB-Grant DIDKey {grant_did} {sign_message(grant_sk, payload)}",
                    "X-AWEB-Grant-ID": grant_id,
                    "X-AWEB-Timestamp": timestamp,
                    "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(payload)
                    .decode()
                    .rstrip("="),
                },
            )

        allowed = await grant_read()
        assert allowed.status_code == 200, allowed.text
        identity_read = await request(env, bob, "GET", path, did_aw=stable)
        assert identity_read.status_code == 200, identity_read.text
        other = (
            await registry.register_did(env.actors["carol"].did, env.actors["carol"].sk)
        ).did_aw
        await env.db.execute(
            "UPDATE {{tables.agents}} SET did_aw=$1,address=NULL,did_aw_verified_key=NULL WHERE agent_id=$2",
            other,
            bob.id,
        )
        refused = await grant_read()
        assert refused.status_code == 403, refused.text
        identity_refused = await request(env, bob, "GET", path, did_aw="")
        assert identity_refused.status_code == 403, identity_refused.text


@pytest.mark.asyncio
async def test_observing_rotated_identity_excludes_prior_key_projections(privacy_app):
    from aweb.messaging.messages import resolve_agent_by_did

    env = privacy_app
    bob = env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable = (await registry.register_did(bob.did, bob.sk)).did_aw
        await register_creator_chain(
            env, kind=IdentityKind.AGENT, stable_id=stable, key=SigningKey(bob.sk)
        )
        bob.certificate = certificate(env, bob, stable)
        admitted = await request(env, bob, "POST", "/v1/connect", {})
        assert admitted.status_code == 200, admitted.text
        old_key, old_certificate = bob.did, bob.certificate
        new_sk, _, new_key = _make_keypair()
        await registry.rotate_key(stable, new_key, bob.sk, new_sk)
        old_sk = bob.sk
        bob.did, bob.sk = new_key, new_sk
        authenticated = await request(
            env, bob, "GET", "/v1/messages/inbox", did_aw=stable
        )
        assert authenticated.status_code == 200, authenticated.text
        old_row = await env.db.fetch_one(
            "SELECT did_key,did_aw_verified_key FROM {{tables.agents}} WHERE agent_id=$1",
            bob.id,
        )
        assert old_row["did_key"] == old_key
        assert old_row["did_aw_verified_key"] is None
        assert await resolve_agent_by_did(env.infra, stable) is None
        # A superseded positive cache entry must not restore the old marker.
        bob.did, bob.sk = old_key, old_sk
        denied = await request(env, bob, "GET", "/v1/team", certificate=old_certificate)
        assert denied.status_code == 403, denied.text


@pytest.mark.asyncio
async def test_cached_prior_key_cannot_change_routing_markers(privacy_app):
    from collections import OrderedDict
    from dataclasses import replace
    from types import SimpleNamespace
    from starlette.requests import Request
    from aweb.identity_binding import (
        refresh_projection_binding,
        verify_identity_binding,
    )
    from aweb.messaging.messages import resolve_agent_by_did

    env = privacy_app
    bob = env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable = (await registry.register_did(bob.did, bob.sk)).did_aw
        await register_creator_chain(
            env, kind=IdentityKind.AGENT, stable_id=stable, key=SigningKey(bob.sk)
        )
        bob.certificate = certificate(env, bob, stable)
        assert (await request(env, bob, "POST", "/v1/connect", {})).status_code == 200
        old_cache = OrderedDict(env.app.state.identity_binding_cache)
        new_sk, _, new_key = _make_keypair()
        await registry.rotate_key(stable, new_key, bob.sk, new_sk)
        new_row = await env.db.fetch_one(
            "INSERT INTO {{tables.agents}} (team_id,did_key,did_aw,alias,identity_scope, inbound_mode, name_prefix) "
            "VALUES ($1,$2,$3,'new-bob','global', 'open', $4) RETURNING agent_id",
            TEAM,
            new_key,
            stable,
            member_name_prefix("new-bob"),
        )
        other_worker = Request(
            {
                "type": "http",
                "app": SimpleNamespace(
                    state=SimpleNamespace(awid_registry_client=registry)
                ),
            }
        )
        current = await verify_identity_binding(
            other_worker, did_key=new_key, did_aw=stable
        )
        await refresh_projection_binding(
            env.db, agent_id=new_row["agent_id"], did_key=new_key, binding=current
        )
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        # Model the allowed 60-second authentication cache of a different worker.
        # The enrolled identity's tree names the new key, so the old key is refused.
        env.app.state.identity_binding_cache = old_cache
        cached_auth = await request(env, bob, "GET", "/v1/team")
        assert cached_auth.status_code == 403, cached_auth.text
        assert cached_auth.json()["detail"] == "subject_mismatch"
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert (await resolve_agent_by_did(env.infra, stable))["agent_id"] == new_row[
            "agent_id"
        ]
        # The cached binding itself cannot move the marker back to the old key.
        cached_binding = next(
            value
            for (did_aw, did_key, *_), (_, value) in old_cache.items()
            if did_aw == stable and did_key == bob.did
        )
        assert not replace(cached_binding, fresh_observation=False).fresh_observation
        assert (
            await refresh_projection_binding(
                env.db,
                agent_id=bob.id,
                did_key=bob.did,
                binding=replace(cached_binding, fresh_observation=False),
            )
            is None
        )
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert (await resolve_agent_by_did(env.infra, stable))["agent_id"] == new_row[
            "agent_id"
        ]


@pytest.mark.asyncio
async def test_operator_verification_restores_only_bound_projections(privacy_app):
    import asyncio
    import os
    import sys
    from urllib.parse import quote
    from aweb.messaging.messages import resolve_agent_by_did

    env = privacy_app
    bob, alice, carol = (env.actors[name] for name in ("bob", "alice", "carol"))
    async with registry_listener(env, answer_from=env.registry) as (registry, origin):
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        self_derived = stable_id_from_did_key(carol.did)
        for actor, claim, claimed_address in (
            (bob, stable, address),
            (alice, stable, None),
            (carol, self_derived, None),
        ):
            await env.db.execute(
                "UPDATE {{tables.agents}} SET identity_scope='global',did_aw=$2,address=$3,did_aw_verified_key=NULL WHERE agent_id=$1",
                actor.id,
                claim,
                claimed_address,
            )
        _, _, claimless_key = _make_keypair()
        await env.db.execute(
            "INSERT INTO {{tables.agents}} (team_id,did_key,alias,identity_scope, inbound_mode, name_prefix) "
            "VALUES ($1,$2,'claimless','global', 'open', $3)",
            TEAM,
            claimless_key,
            member_name_prefix("claimless"),
        )
        db_name = await env.db.fetch_value("SELECT current_database()")
        child_env = dict(os.environ)
        user = quote(os.environ.get("TEST_DB_USER", "postgres"), safe="")
        password = quote(os.environ.get("TEST_DB_PASSWORD", "postgres"), safe="")
        host = os.environ.get("TEST_DB_HOST", "localhost")
        port = os.environ.get("TEST_DB_PORT", "5432")
        child_env.update(
            AWEB_DATABASE_URL=f"postgresql://{user}:{password}@{host}:{port}/{db_name}",
            AWID_REGISTRY_URL=origin,
        )

        async def operator(*options):
            command = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                "from aweb.cli import app; app()",
                "verify-identity-bindings",
                *options,
                env=child_env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            output, error = await asyncio.wait_for(command.communicate(), 30)
            assert command.returncode == 1, error.decode()
            return json.loads(output)

        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert await resolve_agent_by_did(env.infra, stable) is None
        expected = dict(verified=1, self_derived=1, unbound=1, awid_error=0)
        assert await operator("--dry-run") == expected
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert await operator() == expected
        after = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert [{**dict(row), "did_aw_verified_key": None} for row in after] == [
            dict(row) for row in before
        ]
        assert (await resolve_agent_by_did(env.infra, stable))["agent_id"] == bob.id
        assert (await resolve_agent_by_did(env.infra, self_derived))[
            "agent_id"
        ] == carol.id
        assert (
            next(row for row in after if row["agent_id"] == alice.id)[
                "did_aw_verified_key"
            ]
            is None
        )
        assert await operator() == dict(
            verified=0, self_derived=0, unbound=1, awid_error=0
        )
        assert after == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )


@pytest.mark.asyncio
async def test_operator_verification_preserves_rows_on_registry_error(privacy_app):
    from aweb.identity_binding import verify_pending_identity_bindings

    env = privacy_app
    bob = env.actors["bob"]
    await env.db.execute(
        "UPDATE {{tables.agents}} SET identity_scope='local',did_aw=NULL,address=NULL,did_aw_verified_key=NULL"
    )
    async with registry_listener(env, answer_from=env.registry) as (registry, origin):
        stable = (await registry.register_did(bob.did, bob.sk)).did_aw
        await env.db.execute(
            "UPDATE {{tables.agents}} SET identity_scope='global',did_aw=$2 WHERE agent_id=$1",
            bob.id,
            stable,
        )
    client = CachedRegistryClient(origin, env.redis)
    try:
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert await verify_pending_identity_bindings(env.db, client) == dict(
            verified=0, self_derived=0, unbound=0, awid_error=1
        )
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_verified_proxy_context_rechecks_subject_binding(
    privacy_app, monkeypatch
):
    from starlette.requests import Request
    from aweb.service_errors import IdentityBindingError
    from aweb.internal_auth import build_internal_auth_header_value
    from aweb.mcp.auth import MCPAuthMiddleware

    env = privacy_app
    bob, alice = env.actors["bob"], env.actors["alice"]
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", "binding-test-disposable-secret")
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        admitted = await request(
            env,
            bob,
            "POST",
            "/v1/connect",
            {},
            certificate=certificate(env, bob, stable, address),
        )
        assert admitted.status_code == 200, admitted.text
        user_id = str(uuid4())
        headers = {
            "X-Team-ID": TEAM,
            "X-User-ID": user_id,
            "X-AWEB-Actor-ID": str(bob.id),
            "X-AWEB-Auth": build_internal_auth_header_value(
                secret="binding-test-disposable-secret",
                team_id=TEAM,
                principal_type="u",
                principal_id=user_id,
                actor_id=str(bob.id),
            ),
        }
        middleware = MCPAuthMiddleware(app=env.app, db_infra=env.infra)

        def proxy_request():
            return Request(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/mcp",
                    "headers": [
                        (k.lower().encode(), v.encode()) for k, v in headers.items()
                    ],
                    "app": env.app,
                }
            )

        auth = await middleware._resolve_auth(proxy_request())
        assert auth.did_aw == stable and auth.did_key == bob.did
        other = (await registry.register_did(alice.did, alice.sk)).did_aw
        await env.db.execute(
            "UPDATE {{tables.agents}} SET did_aw=$2,address=NULL,did_aw_verified_key=NULL WHERE agent_id=$1",
            bob.id,
            other,
        )
        with pytest.raises(IdentityBindingError) as refused:
            await middleware._resolve_auth(proxy_request())
        assert refused.value.status_code == 403


async def assert_policy_admissions(env, *actors):
    for actor in actors:
        row = await env.db.fetch_one(
            """SELECT a.certificate_id, a.accepted_team_did_key, a.did_aw_verified_key
               FROM {{tables.agents}} a JOIN {{tables.workspaces}} w USING (agent_id)
               WHERE a.team_id = $1 AND w.team_id = $1
                 AND a.agent_id = $2 AND w.workspace_id = $3""",
            actor.team_id,
            actor.id,
            actor.workspace,
        )
        assert row is not None
        assert (
            row["certificate_id"]
            == decode_team_certificate(actor.certificate)["certificate_id"]
        )
        assert row["accepted_team_did_key"] == env.team_did
        assert row["did_aw_verified_key"] == actor.did


@pytest_asyncio.fixture
async def recipient_policy_world(privacy_database_template, monkeypatch):
    async with (
        privacy_database_template.clone() as pool,
        privacy_stack(
            pool, monkeypatch, aliases=(), run_migrations=False, admit_members=False
        ) as env,
    ):
        outside = "outside:example.test"
        await register_messaging_team(env, team_id=outside)
        for alias, team in (("alice", outside), ("bob", TEAM), ("carol", TEAM)):
            member = await admit_messaging_actor(
                env, alias=alias, team_id=team, kind=IdentityKind.AGENT
            )
            env.actors[alias] = privacy_actor(member)
        yield env


@pytest.mark.asyncio
@pytest.mark.parametrize("target_kind", ["did_key", "did_aw"])
@pytest.mark.parametrize("keep_marker", [False, True], ids=["historical", "verified"])
@pytest.mark.parametrize(
    "keep_agent_ref", [False, True], ids=["did-reference", "agent-reference"]
)
async def test_stored_mail_and_chat_routes_keep_recipient_policy(
    recipient_policy_world, target_kind, keep_marker, keep_agent_ref
):
    from fastapi import FastAPI
    from starlette.responses import JSONResponse
    from aweb.mcp.auth import MCPAuthMiddleware
    from aweb.mcp.tools.chat import send_chat

    env = recipient_policy_world
    sender, recipient = env.actors["alice"], env.actors["bob"]
    await assert_policy_admissions(env, sender, recipient)
    async with registry_listener(env, answer_from=env.registry) as (registry, _):

        async def signed(actor, method, path, payload=None):
            body = json.dumps(payload).encode() if payload is not None else b""
            headers = _signed_team_headers(
                actor.sk, actor.did, actor.team_id, actor.certificate, body
            )
            return await env.client.request(
                method,
                path,
                content=body,
                headers={**headers, "Content-Type": "application/json"},
            )

        # Auth establishes the current bindings before any stable-DID routing.
        for actor in (sender, recipient):
            admitted = await signed(actor, "GET", "/v1/team")
            assert admitted.status_code == 200, admitted.text
        target = recipient.did if target_kind == "did_key" else recipient.stable_id
        mail = await signed(
            sender,
            "POST",
            "/v1/messages",
            {"to_did": target, "subject": "policy", "body": "while open"},
        )
        chat = await signed(
            sender,
            "POST",
            "/v1/chat/sessions",
            {"to_dids": [target], "message": "while open"},
        )
        assert (mail.status_code, chat.status_code) == (200, 200), (
            mail.text,
            chat.text,
        )
        if not keep_agent_ref:
            await env.db.execute(
                "UPDATE {{tables.chat_participants}} SET agent_id=NULL WHERE session_id=$1::uuid AND agent_id=$2",
                chat.json()["session_id"],
                recipient.id,
            )
            await env.db.execute(
                "UPDATE {{tables.conversation_participants}} SET agent_id=NULL WHERE conversation_id=ANY($1::uuid[]) AND agent_id=$2",
                [mail.json()["conversation_id"], chat.json()["session_id"]],
                recipient.id,
            )
        mode = await signed(
            recipient,
            "PATCH",
            "/v1/agents/me/inbound-mode",
            {"inbound_mode": "team_and_contacts"},
        )
        assert mode.status_code == 200, mode.text
        if not keep_marker:
            await env.db.execute(
                "UPDATE {{tables.agents}} SET did_aw_verified_key=NULL WHERE agent_id=$1",
                recipient.id,
            )

        chat_count = await env.db.fetch_value(
            "SELECT count(*) FROM {{tables.chat_messages}} WHERE session_id=$1::uuid",
            chat.json()["session_id"],
        )
        chat_more = await signed(
            sender,
            "POST",
            f"/v1/chat/sessions/{chat.json()['session_id']}/messages",
            {"body": "after policy change"},
        )
        mail_more = await signed(
            sender,
            "POST",
            "/v1/messages",
            {
                "conversation_id": mail.json()["conversation_id"],
                "subject": "policy",
                "body": "after policy change",
            },
        )
        assert (mail_more.status_code, chat_more.status_code) == (403, 403), (
            mail_more.text,
            chat_more.text,
        )

        # Exercise the actual MCP middleware with the same signed sender and
        # real registry, rather than replacing its auth context in the tool.
        mcp_app = FastAPI()

        @mcp_app.post("/")
        async def continue_chat():
            result = await send_chat(
                env.infra,
                env.redis,
                registry_client=registry,
                session_id=chat.json()["session_id"],
                message="MCP policy change",
                plaintext=True,
            )
            return JSONResponse(json.loads(result))

        env.app.mount("/binding-policy-mcp", MCPAuthMiddleware(mcp_app, env.infra))
        mcp_more = await signed(sender, "POST", "/binding-policy-mcp/")
        assert mcp_more.status_code == 200, mcp_more.text
        assert "error" in mcp_more.json(), mcp_more.text
        assert "only accepts" in mcp_more.json()["error"], mcp_more.text
        assert (
            await env.db.fetch_value(
                "SELECT count(*) FROM {{tables.chat_messages}} WHERE session_id=$1::uuid",
                chat.json()["session_id"],
            )
            == chat_count
        )
        # A policy-only raw lookup must not make the historical row routable.
        if not keep_marker:
            from aweb.messaging.chat import resolve_agent_by_did

            assert await resolve_agent_by_did(env.infra, recipient.stable_id) is None


@pytest.mark.asyncio
async def test_retired_group_member_does_not_relax_live_member_policy(
    recipient_policy_world,
):
    env = recipient_policy_world
    sender, bob, retired = (env.actors[name] for name in ("alice", "bob", "carol"))
    await assert_policy_admissions(env, sender, bob, retired)
    async with registry_listener(env, answer_from=env.registry) as (registry, _):

        async def signed(actor, method, path, payload=None):
            body = json.dumps(payload).encode() if payload is not None else b""
            headers = _signed_team_headers(
                actor.sk,
                actor.did,
                actor.team_id,
                actor.certificate,
                body,
            )
            return await env.client.request(
                method,
                path,
                content=body,
                headers={**headers, "Content-Type": "application/json"},
            )

        for actor in (sender, bob, retired):
            assert (await signed(actor, "GET", "/v1/team")).status_code == 200
        created = await signed(
            sender,
            "POST",
            "/v1/chat/sessions",
            {"to_dids": [bob.did, retired.did], "message": "group"},
        )
        assert created.status_code == 200, created.text
        session = created.json()["session_id"]
        # Keep the stored routes while simulating legacy rows after retirement
        # and before verification evidence was retained.
        await env.db.execute(
            "UPDATE {{tables.agents}} SET deleted_at=clock_timestamp() WHERE agent_id=$1",
            retired.id,
        )
        await env.db.execute(
            "UPDATE {{tables.agents}} SET did_aw_verified_key=NULL WHERE agent_id=$1",
            bob.id,
        )
        allowed = await signed(
            sender,
            "POST",
            f"/v1/chat/sessions/{session}/messages",
            {"body": "remaining member open"},
        )
        assert allowed.status_code == 200, allowed.text
        from fastapi import FastAPI
        from fastapi.responses import JSONResponse
        from aweb.mcp.auth import MCPAuthMiddleware
        from aweb.mcp.tools.chat import send_chat

        mcp_app = FastAPI()

        @mcp_app.post("/")
        async def continue_group_chat():
            result = await send_chat(
                env.infra,
                env.redis,
                registry_client=registry,
                session_id=session,
                message="remaining member via MCP",
                plaintext=True,
            )
            return JSONResponse(json.loads(result))

        env.app.mount("/retired-group-mcp", MCPAuthMiddleware(mcp_app, env.infra))
        mcp_allowed = await signed(sender, "POST", "/retired-group-mcp/")
        assert mcp_allowed.status_code == 200, mcp_allowed.text
        assert mcp_allowed.json().get("message_id"), mcp_allowed.text
        tightened = await signed(
            bob,
            "PATCH",
            "/v1/agents/me/inbound-mode",
            {"inbound_mode": "team_and_contacts"},
        )
        assert tightened.status_code == 200, tightened.text
        before = await env.db.fetch_value(
            "SELECT count(*) FROM {{tables.chat_messages}} WHERE session_id=$1::uuid",
            session,
        )
        refused = await signed(
            sender,
            "POST",
            f"/v1/chat/sessions/{session}/messages",
            {"body": "remaining member restricted"},
        )
        assert refused.status_code == 403, refused.text
        mcp_refused = await signed(sender, "POST", "/retired-group-mcp/")
        assert mcp_refused.status_code == 200, mcp_refused.text
        assert "only accepts" in mcp_refused.json()["error"], mcp_refused.text
        assert (
            await env.db.fetch_value(
                "SELECT count(*) FROM {{tables.chat_messages}} WHERE session_id=$1::uuid",
                session,
            )
            == before
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["did_key", "address", "stable_only"])
@pytest.mark.parametrize(
    "evidence",
    [
        "current",
        "old_key",
        "other_stable",
        "other_address",
        "unavailable",
        "invalid_signature",
    ],
)
async def test_signed_continuation_after_rotation_keeps_stored_route(
    privacy_app, target, evidence
):
    from contextlib import AsyncExitStack
    from aweb.messaging.messages import resolve_agent_by_did

    env = privacy_app
    alice, bob = env.actors["alice"], env.actors["bob"]
    async with AsyncExitStack() as stack:
        listener = await stack.enter_async_context(AsyncExitStack())
        registry, origin = await listener.enter_async_context(
            registry_listener(env, answer_from=env.registry)
        )
        await admit_fixture_member(env, alice, team_id=TEAM)
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        bob.certificate = certificate(env, bob, stable, address)
        assert (await request(env, bob, "POST", "/v1/connect", {})).status_code == 200
        opened = await request(
            env,
            alice,
            "POST",
            "/v1/messages",
            {
                "to_did": stable,
                "subject": "before rotation",
                "body": "before rotation",
            },
        )
        assert opened.status_code == 200, opened.text
        conversation_id = opened.json()["conversation_id"]
        participant = await env.db.fetch_one(
            "SELECT * FROM {{tables.conversation_participants}} WHERE conversation_id=$1::uuid AND did=$2",
            conversation_id,
            stable,
        )
        # A DID selector records the identity, not a membership projection.
        assert participant["agent_id"] is None
        assert participant["address"] == address
        old_key = bob.did
        new_sk, _, new_key = _make_keypair()
        await registry.rotate_key(stable, new_key, bob.sk, new_sk)
        bob.sk, bob.did = new_sk, new_key
        authenticated = await request(
            env, bob, "GET", "/v1/messages/inbox", did_aw=stable
        )
        assert authenticated.status_code == 200, authenticated.text
        assert await resolve_agent_by_did(env.infra, stable) is None
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        before_count = await env.db.fetch_value(
            "SELECT COUNT(*) FROM {{tables.messages}}"
        )

        signed_key = old_key if evidence == "old_key" else new_key
        signed_stable = (
            stable_id_from_did_key(alice.did) if evidence == "other_stable" else stable
        )
        signed_address = (
            "identity.test/elsewhere" if evidence == "other_address" else address
        )
        timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        message_id = str(uuid4())
        fields = dict(
            type="mail",
            **{"from": "alice"},
            from_did=alice.did,
            to=(
                signed_address
                if target == "address" or evidence == "other_address"
                else signed_key
                if target == "did_key"
                else signed_stable
            ),
            to_stable_id=signed_stable,
            priority="normal",
            subject="after rotation",
            body="after rotation",
            message_id=message_id,
            timestamp=timestamp,
            conversation_id=conversation_id,
        )
        if target != "stable_only" or evidence == "old_key":
            fields["to_did"] = signed_key
        signed_payload = canonical_json_bytes(fields).decode()
        signing_key = new_sk if evidence == "invalid_signature" else alice.sk
        payload = dict(
            conversation_id=conversation_id,
            subject="after rotation",
            body="after rotation",
            message_id=message_id,
            timestamp=timestamp,
            from_did=alice.did,
            signature=sign_message(signing_key, signed_payload.encode()),
            signed_payload=signed_payload,
        )
        # Close the real dependency, rather than substituting its resolver.
        if evidence == "unavailable":
            cached = CachedRegistryClient(origin, env.redis)
            await cached.get_team_public_key("example.test", TEAM.split(":")[0])
            await cached.get_team_revocations("example.test", TEAM.split(":")[0])
            await listener.aclose()
            available_registry = env.app.state.awid_registry_client
            stack.callback(
                setattr, env.app.state, "awid_registry_client", available_registry
            )
            stack.push_async_callback(cached.aclose)
            env.app.state.awid_registry_client = cached
        result = await request(env, alice, "POST", "/v1/messages", payload)
        if evidence == "current":
            assert result.status_code == 200, result.text
            stored = await env.db.fetch_one(
                "SELECT to_agent_id,to_did FROM {{tables.messages}} WHERE message_id=$1::uuid",
                message_id,
            )
            assert stored["to_agent_id"] is None
            assert stored["to_did"] == stable
        else:
            assert result.status_code == (503 if evidence == "unavailable" else 403), (
                result.text
            )
            if evidence == "unavailable":
                assert result.json()["detail"] == "identity_binding_unavailable"
            assert (
                await env.db.fetch_value("SELECT COUNT(*) FROM {{tables.messages}}")
                == before_count
            )
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        assert await resolve_agent_by_did(env.infra, stable) is None
        # A stored continuation must not restore stable-DID routing for new mail.
        if evidence == "unavailable":
            # Restore real AWID for the independent first-contact neighbor.
            env.app.state.awid_registry_client = available_registry
        new_mail = await request(
            env,
            alice,
            "POST",
            "/v1/messages",
            {
                "to_did": stable,
                "subject": "new route",
                "body": "new route",
                "new_conversation": True,
                "conversation_id": str(uuid4()),
            },
        )
        assert new_mail.status_code == 422, new_mail.text
        assert "Bare did:aw first-contact is unsupported" in new_mail.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "publish",
        "origin",
        "key",
        "wrong_stable",
        "wrong_key",
        "wrong_origin",
        "missing",
        "unavailable",
    ],
)
async def test_federation_target_refreshes_stale_binding_before_refusal(
    privacy_app, change
):
    from contextlib import AsyncExitStack
    from aweb.federation.envelope import FederationEnvelope
    from aweb.routes.federation import _resolve_target_identity
    from awid.federation_errors import FederationAuthorityError

    env = privacy_app
    bob = env.actors["bob"]
    origin = "https://receiver.identity.test"
    async with AsyncExitStack() as stack:
        listener = await stack.enter_async_context(AsyncExitStack())
        registry, registry_origin = await listener.enter_async_context(
            registry_listener(env, answer_from=env.registry)
        )
        stable, address = await register(env, registry, bob, kind=IdentityKind.AGENT)
        if change == "origin":
            await registry.update_namespace_delivery_origin(
                "identity.test", env.team_sk, "https://previous.identity.test"
            )
        cached = CachedRegistryClient(registry_origin, env.redis)
        answer_namespace_authority_from(cached, (env.registry, registry_origin))
        stack.push_async_callback(cached.aclose)
        env.app.state.awid_registry_client = cached
        bob.certificate = certificate(env, bob, stable, address)
        connected = await request(env, bob, "POST", "/v1/connect", {})
        assert connected.status_code == 200, connected.text
        row = await env.db.fetch_one(
            "SELECT did_key,did_aw_verified_key FROM {{tables.agents}} WHERE agent_id=$1",
            bob.id,
        )
        assert row["did_aw_verified_key"] == row["did_key"]
        old = await cached.resolve_address("identity.test", "bob")
        assert old.delivery.origin == (
            "https://previous.identity.test" if change == "origin" else None
        )
        if change not in {"missing", "unavailable"}:
            await registry.update_namespace_delivery_origin(
                "identity.test", env.team_sk, origin
            )
        current_key = bob.did
        if change == "key":
            new_sk, _, current_key = _make_keypair()
            await registry.rotate_key(stable, current_key, bob.sk, new_sk)
        envelope = FederationEnvelope(
            type="mail",
            sender_did_aw=env.actors["alice"].did,
            sender_current_did_key=env.actors["alice"].did,
            target_did_aw=stable_id_from_did_key(env.actors["alice"].did)
            if change == "wrong_stable"
            else stable,
            target_current_did_key=env.actors["alice"].did
            if change == "wrong_key"
            else current_key,
            target_address=address,
            target_delivery_origin="https://different.identity.test"
            if change == "wrong_origin"
            else origin,
            message_id=str(uuid4()),
            conversation_id=str(uuid4()),
            timestamp=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            subject="route refresh",
            body="route refresh",
            signed_payload="{}",
        )
        if change == "unavailable":
            await listener.aclose()
        reasons = dict(
            wrong_stable="recipient_address_did_mismatch",
            wrong_key="recipient_current_key_mismatch",
            wrong_origin="recipient_route_mismatch",
            missing="recipient_route_missing",
            unavailable="federation_authority_coordination_unavailable",
        )
        if change in reasons:
            with pytest.raises(FederationAuthorityError) as refused:
                await _resolve_target_identity(
                    cached, envelope, stored_route_continuation=False
                )
            assert refused.value.reason == reasons[change]
            if change == "unavailable":
                assert refused.value.http_status == 503
        else:
            await _resolve_target_identity(
                cached, envelope, stored_route_continuation=False
            )
            # The fresh observation updates the real shared cache. The same hot
            # path remains usable with the actual AWID listener stopped.
            await listener.aclose()
            await _resolve_target_identity(
                cached, envelope, stored_route_continuation=False
            )
        assert row == await env.db.fetch_one(
            "SELECT did_key,did_aw_verified_key FROM {{tables.agents}} WHERE agent_id=$1",
            bob.id,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "observation",
    [
        "fresh",
        "missing",
        "cached",
        "mapping",
        "wrong_key",
        "wrong_stable",
        "wrong_address",
        "unclaimed",
    ],
)
async def test_public_connect_requires_matching_fresh_observation(
    privacy_app, observation
):
    from contextlib import AsyncExitStack
    from dataclasses import asdict, replace
    from types import SimpleNamespace
    from aweb.identity_binding import observe_identity_binding
    from aweb.routes.connect import connect_agent
    from awid.identity_observation import observe_identity_kind

    env = privacy_app
    signing_key, _, did_key = _make_keypair()
    actor = SimpleNamespace(sk=signing_key, did=did_key)
    async with AsyncExitStack() as stack:
        listener = await stack.enter_async_context(AsyncExitStack())
        registry, _ = await listener.enter_async_context(
            registry_listener(env, answer_from=env.registry)
        )
        stable, address = await register(
            env, registry, actor, name="hosted", kind=IdentityKind.AGENT
        )
        binding = await observe_identity_binding(
            registry, did_key=did_key, did_aw=stable, address=address
        )
        member_chain = await observe_identity_kind(registry, binding)
        cert_info = dict(
            team_id=TEAM,
            alias="hosted",
            did_key=did_key,
            identity_scope="global",
            member_did_aw=stable,
            member_address=address,
            certificate_id="public-connect-hosted",
            # These derived fields are deliberately insufficient as connect input.
            verified_member_did_aw=stable,
            verified_member_address=address,
            did_aw_verified_key=did_key,
            identity_binding_fresh=True,
        )
        supplied = binding
        if observation == "missing":
            supplied = None
        elif observation == "cached":
            supplied = replace(binding, fresh_observation=False)
        elif observation == "mapping":
            supplied = asdict(binding)
        elif observation == "wrong_key":
            cert_info["did_key"] = env.actors["alice"].did
        elif observation == "wrong_stable":
            cert_info["member_did_aw"] = stable_id_from_did_key(env.actors["alice"].did)
        elif observation == "wrong_address":
            cert_info["member_address"] = "identity.test/other"
        elif observation == "unclaimed":
            cert_info["member_did_aw"] = cert_info["member_address"] = ""
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        # The authoritative read has finished and the actual listener is stopped
        # before the caller opens its enclosing provisioning transaction.
        await listener.aclose()
        async with env.db.transaction() as tx:
            kwargs = dict(
                db=tx,
                cert_info=cert_info,
                team_did_key=env.team_did,
                hostname="hosted",
                workspace_path="/hosted",
                repo_origin="",
                human_name="",
                agent_type="agent",
                member_chain=member_chain,
            )
            if observation != "missing":
                kwargs["identity_binding"] = supplied
            if observation == "fresh":
                result = await connect_agent(**kwargs)
                assert binding.did_key == did_key
                row = await tx.fetch_one(
                    "SELECT did_key,did_aw,address,did_aw_verified_key FROM {{tables.agents}} WHERE agent_id=$1::uuid",
                    result["agent_id"],
                )
                assert row == dict(
                    did_key=did_key,
                    did_aw=stable,
                    address=address,
                    did_aw_verified_key=did_key,
                )
            else:
                with pytest.raises(ValueError, match="^identity_binding_mismatch$"):
                    await connect_agent(**kwargs)
                assert before == await tx.fetch_all(
                    "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
                )
        if observation == "fresh":
            assert len(before) + 1 == await env.db.fetch_value(
                "SELECT COUNT(*) FROM {{tables.agents}}"
            )


@pytest.mark.asyncio
@pytest.mark.parametrize("carrier", ["body", "header"])
async def test_http_connect_cannot_supply_binding_observation(privacy_app, carrier):
    env = privacy_app
    alice, bob = env.actors["alice"], env.actors["bob"]
    async with registry_listener(env, answer_from=env.registry) as (registry, _):
        stable = (await registry.register_did(alice.did, alice.sk)).did_aw
        forged = certificate(env, bob, stable)
        evidence = dict(
            did_key=bob.did, did_aw=stable, address="", fresh_observation=True
        )
        payload = {"identity_binding": evidence} if carrier == "body" else {}
        body = json.dumps(payload).encode()
        headers = _signed_team_headers(bob.sk, bob.did, TEAM, forged, body)
        if carrier == "header":
            headers["X-AWEB-Identity-Binding"] = json.dumps(evidence)
        before = await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
        result = await env.client.post(
            "/v1/connect",
            content=body,
            headers={**headers, "Content-Type": "application/json"},
        )
        assert result.status_code == 403, result.text
        assert result.json()["detail"] == "identity_binding_mismatch"
        assert before == await env.db.fetch_all(
            "SELECT * FROM {{tables.agents}} ORDER BY agent_id"
        )
