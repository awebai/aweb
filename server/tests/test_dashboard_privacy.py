"""Dashboard isolation through the real apps, PostgreSQL, Redis and HTTP.

Only transport and resource setup are supplied here. No auth, routing, mutation,
query or event behavior is mocked. All identities and data are disposable.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import os
import socket
import ssl
from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from redis.asyncio import Redis
from redis.asyncio.client import PubSub
from starlette.requests import Request
import uvicorn

from aweb.api import create_app
from aweb.embedding import OutboxRecoveryOwnership
from aweb.outbox_recovery import stop_outbox_recovery
from aweb.db import DatabaseInfra
from aweb.events import (
    MessageDeliveredEvent,
    ChatMessageEvent,
    TaskCreatedEvent,
    publish_event,
    team_events_channel_name,
)
from aweb.mutation_hooks import create_mutation_handler
from aweb.internal_auth import build_internal_auth_header_value
from aweb.routes.status import status_stream
from aweb.team_auth_deps import TeamIdentity
from awid.did import did_key_from_signing_key
from awid.ratelimit import MemoryFixedWindowRateLimiter
from awid.registry import RegistryClient
from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app as create_registry_app
from awid_service.testing import Registry, ServiceTransport
from dashboard_test_support import _JWT_SECRET, _make_jwt
from messaging_actor_support import (
    admit_fixture_member,
    privacy_actor,
    root_namespace,
    register_creator_chain,
    register_messaging_actors,
)
from nacl.signing import SigningKey
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _make_keypair,
    _signed_identity_headers,
    _signed_team_headers,
)
from awid.identity_observation import IdentityKind

# Avoid channel/key collisions when sharing the gate Redis with other runs.
TEAM_NAME = f"privacy-{uuid4().hex[:12]}"
TEAM = f"{TEAM_NAME}:example.test"
# This module names one team even when its databases are recreated. Preserve
# that team's authority across fixtures: shared Redis may still cache its key
# when an ephemeral registry origin is reused.
_TEAM_SIGNING_KEY, _, _TEAM_DID_KEY = _make_keypair()


@pytest_asyncio.fixture
async def privacy_app(shared_test_pool, monkeypatch, request):
    """Ordinary members, admitted through real connect with their chains."""
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        admit_members=True,
        proxy_verification=getattr(request, "param", None),
    ) as env:
        yield env


@pytest_asyncio.fixture
async def legacy_privacy_app(shared_test_pool, monkeypatch):
    """Member rows with no certificate on file, for tests that own the first
    acceptance: initial admission, certificate absence or pinning."""
    async with privacy_stack(shared_test_pool, monkeypatch, admit_members=False) as env:
        yield env


@pytest_asyncio.fixture
async def cloned_privacy_app(privacy_database_template, monkeypatch, request):
    async with privacy_database_template.clone() as pool:
        async with privacy_stack(
            pool,
            monkeypatch,
            proxy_verification=getattr(request, "param", None),
            run_migrations=False,
            admit_members=True,
        ) as env:
            yield env


@pytest_asyncio.fixture
async def registered_privacy_app(shared_test_pool, monkeypatch):
    async with privacy_stack(
        shared_test_pool, monkeypatch, aliases=(), admit_members=False
    ) as env:
        actors = await register_messaging_actors(
            env,
            team_id=TEAM,
            aliases=("alice", "bob", "carol"),
            local=True,
            kind=IdentityKind.AGENT,
        )
        env.actors.update(
            {alias: privacy_actor(actor) for alias, actor in actors.items()}
        )
        yield env


@pytest_asyncio.fixture
async def pre_chat_coverage_privacy_app(
    shared_test_pool, monkeypatch, chat_coverage_upgrade
):
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        database=chat_coverage_upgrade.infra,
        admit_members=False,
    ) as env:
        yield env


@asynccontextmanager
async def privacy_stack(
    shared_test_pool,
    monkeypatch,
    tls=None,
    *,
    aliases=("alice", "bob", "carol"),
    team_visibility="public",
    database=None,
    outbox_recovery=OutboxRecoveryOwnership.NATIVE,
    proxy_verification=None,
    workspace_counts=None,
    registry_rate_limiter=None,
    run_migrations=True,
    member_admission=None,
    admit_members: bool,
):
    """The real apps behind one HTTP server; tls is (host, Certificates covering
    host) to serve over TLS, so the server's public origin is https.

    admit_members admits each seeded member through real /v1/connect under its
    own certificate, carrying a root-issued chain from the stack's one
    root-controlled namespace; False leaves the rows with no certificate on file."""
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://unused/test")
    service_token = "privacy-tests-disposable-service-token"
    monkeypatch.setenv("AWID_SERVICE_TOKEN", service_token)
    # Candidate runners provide Redis as a service, not a local executable.
    # Never flush this shared database; team/workspace/session keys are unique.
    async with Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
        decode_responses=True,
    ) as redis:
        await redis.ping()
        db = database if database is not None else DatabaseInfra()
        await db.initialize(shared_pool=shared_test_pool, run_migrations=run_migrations)
        registry_db = AwidDatabaseInfra(schema="privacy_registry")
        await registry_db.initialize(
            shared_pool=shared_test_pool, run_migrations=run_migrations
        )
        # Registry rate limits are not under test here; an in-memory window
        # keeps each app's DID registrations out of the per-IP window that
        # every run on the shared Redis would otherwise consume.
        registry_app = create_registry_app(
            db_infra=registry_db,
            redis=redis,
            rate_limiter=registry_rate_limiter or MemoryFixedWindowRateLimiter(),
        )
        # The registry's public origin, which covering controller signatures name.
        registry_app.state.awid_public_origins = ("http://registry.test",)
        async with registry_app.router.lifespan_context(registry_app):
            fixture_registry = Registry(
                app=registry_app,
                db=registry_db.get_manager(),
                transport=ServiceTransport(registry_app),
                registry_url="http://registry.test",
            )
            namespace_key = await fixture_registry.ensure_namespace(
                domain="example.test"
            )
            registry = RegistryClient(
                registry_url="http://registry.test",
                transport=fixture_registry.transport,
                service_token=service_token,
                domain_verifier=fixture_registry.namespace_authority,
            )
            app = create_app(
                host_runs_outbox_recovery=outbox_recovery
                is OutboxRecoveryOwnership.HOST,
                proxy_verification=proxy_verification,
                member_admission=member_admission,
            )
            # Externally provisioned resources, exactly as an embedding host
            # supplies them; lifecycle startup would create different ones.
            app.state.db = db
            app.state.redis = redis
            app.state.awid_registry_client = registry
            app.state.dashboard_jwt_secret = _JWT_SECRET
            dispatched = []
            handler = create_mutation_handler(redis, db)

            async def observe_mutation(event_type, context):
                dispatched.append((event_type, dict(context)))
                return await handler(event_type, context)

            app.state.on_mutation = observe_mutation
            manager = db.get_manager("aweb")
            team_sk, team_did = _TEAM_SIGNING_KEY, _TEAM_DID_KEY
            if aliases:
                await manager.execute(
                    "INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key) "
                    "VALUES ($1, 'example.test', $2, $3)",
                    TEAM,
                    TEAM_NAME,
                    team_did,
                )
            await registry.register_team(
                domain="example.test",
                name=TEAM_NAME,
                display_name=TEAM_NAME,
                team_did_key=team_did,
                visibility=team_visibility,
                namespace_controller_signing_key=namespace_key,
            )
            actors = {}
            for alias in aliases:
                sk, _, did = _make_keypair()
                agent_id, workspace_id = uuid4(), uuid4()
                await manager.execute(
                    "INSERT INTO {{tables.agents}} "
                    "(agent_id, team_id, did_key, alias, identity_scope, inbound_mode) "
                    "VALUES ($1, $2, $3, $4, 'local', 'open')",
                    agent_id,
                    TEAM,
                    did,
                    alias,
                )
                extras = (workspace_counts or {}).get(alias, 1) - 1
                workspace_ids = [workspace_id, *(uuid4() for _ in range(extras))]
                for index, workspace in enumerate(workspace_ids):
                    await manager.execute(
                        "INSERT INTO {{tables.workspaces}} (workspace_id, team_id, agent_id, alias) "
                        "VALUES ($1, $2, $3, $4)",
                        workspace,
                        TEAM,
                        agent_id,
                        alias if index == 0 else f"{alias}-workspace-{index + 1}",
                    )
                certificate = _encode_certificate(
                    _make_certificate(
                        team_sk,
                        team_did,
                        did,
                        team_id=TEAM,
                        alias=alias,
                        identity_scope="local",
                        certificate_id=f"privacy-{alias}",
                    )
                )
                actors[alias] = SimpleNamespace(
                    sk=sk,
                    did=did,
                    id=agent_id,
                    workspace=workspace_id,
                    workspace_ids=workspace_ids,
                    certificate=certificate,
                )
            host, certificates = tls or ("127.0.0.1", None)
            scheme = "https" if certificates else "http"
            sock = socket.socket()
            sock.bind((host, 0))
            base_url = f"{scheme}://{host}:{sock.getsockname()[1]}"
            app.state.public_origin = base_url
            server_tls = (
                {
                    "ssl_certfile": str(certificates.cert_file),
                    "ssl_keyfile": str(certificates.key_file),
                }
                if certificates
                else {}
            )
            server = uvicorn.Server(
                uvicorn.Config(
                    app, lifespan="off", log_level="error", ws="none", **server_tls
                )
            )
            serving = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                for _ in range(100):
                    if server.started:
                        break
                    await asyncio.sleep(0.02)
                assert server.started
                async with httpx.AsyncClient(
                    base_url=base_url,
                    timeout=5,
                    verify=ssl.create_default_context(cafile=str(certificates.ca_file))
                    if certificates
                    else True,
                ) as client:
                    env = SimpleNamespace(
                        client=client,
                        db=manager,
                        redis=redis,
                        actors=actors,
                        registry_db=registry_db.get_manager(),
                        registry_app=registry_app,
                        registry=fixture_registry,
                        dispatched=dispatched,
                        app=app,
                        infra=db,
                        namespace_sk=namespace_key,
                        namespace_did=did_key_from_signing_key(namespace_key),
                        team_sk=team_sk,
                        team_did=team_did,
                        chain_namespace=None,
                    )
                    if admit_members and actors:
                        env.chain_namespace = await root_namespace(env)
                        for actor in actors.values():
                            await admit_fixture_member(env, actor, team_id=TEAM)
                    yield env
            finally:
                server.should_exit = True
                await asyncio.wait_for(serving, 5)
                sock.close()
                await stop_outbox_recovery(app)
                await registry.aclose()
                await fixture_registry.aclose()
        await registry_db.close()
        if database is None:
            await db.close()


@pytest.mark.asyncio
async def test_privacy_actors_have_registered_memberships(registered_privacy_app):
    env = registered_privacy_app
    registry = env.app.state.awid_registry_client
    certificates = await registry.list_team_certificates(
        "example.test", TEAM_NAME, active_only=True
    )
    assert {certificate.member_did_key for certificate in certificates} == {
        actor.did for actor in env.actors.values()
    }
    registered_ids = {
        certificate.member_did_key: certificate.certificate_id
        for certificate in certificates
    }
    for actor in env.actors.values():
        row = await env.db.fetch_one(
            """SELECT a.certificate_id, a.accepted_team_did_key
               FROM {{tables.agents}} a
               JOIN {{tables.workspaces}} w ON w.agent_id = a.agent_id
               WHERE a.agent_id = $1 AND a.team_id = $2 AND w.workspace_id = $3""",
            actor.id,
            TEAM,
            actor.workspace,
        )
        assert row is not None
        assert row["certificate_id"] == registered_ids[actor.did]
        assert row["accepted_team_did_key"] == env.team_did


async def _request(env, actor, method, path, body=None):
    identity = env.actors[actor]
    content = json.dumps(body).encode() if body is not None else b""
    headers = _signed_identity_headers(identity.sk, identity.did, "", content)
    headers["Content-Type"] = "application/json"
    return await env.client.request(method, path, content=content, headers=headers)


async def _seed_mail(env):
    response = await _request(
        env,
        "alice",
        "POST",
        "/v1/messages",
        {
            "to_did": env.actors["bob"].did,
            "subject": "private subject",
            "body": "private body",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["message_id"]


async def _next_event(lines):
    async with asyncio.timeout(5):
        async for line in lines:
            if line.startswith("data: "):
                return json.loads(line[6:])
    raise AssertionError("SSE ended before expected event")


@pytest.mark.asyncio
async def test_registry_rate_limit_window_is_private_to_each_app(privacy_app):
    # DID registrations count against a per-IP window. Kept in shared Redis,
    # every run on the host would draw from one window; the registry reports
    # the limiter it counts in.
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=privacy_app.registry_app),
        base_url="http://registry.test",
    ) as registry:
        health = await registry.get("/health")
    assert health.status_code == 200, health.text
    assert health.json()["checks"]["rate_limiter"] == "MemoryFixedWindowRateLimiter"


@pytest.mark.asyncio
@pytest.mark.parametrize("visibility", ["public", "private"])
async def test_dashboard_cannot_read_mail_but_participants_can(
    registered_privacy_app, visibility
):
    env = registered_privacy_app
    await env.registry_db.execute(
        "UPDATE {{tables.teams}} SET visibility = $1", visibility
    )
    message_id = await _seed_mail(env)
    # A persisted v2 row exercises the same read boundary independently of send
    # encryption negotiation (which has its own conformance suite).
    encrypted_id = uuid4()
    await env.db.execute(
        """INSERT INTO {{tables.messages}}
        (message_id, team_id, from_did, to_did, from_alias, to_alias,
         from_agent_id, to_agent_id, subject, body, content_mode, message_version,
         encrypted_envelope, encrypted_ciphertext, encrypted_key_wraps,
         encrypted_ciphertext_hash, encrypted_ciphertext_size, encrypted_key_wraps_hash,
         encrypted_inner_header_hash, encrypted_suite, encrypted_signing_key_id, signed_envelope_hash)
        VALUES ($1, $2, $3, $4, 'alice', 'bob', $5, $6, '', '', 'encrypted_v2', 2,
                '{"ciphertext":"opaque"}', 'opaque', '[]', 'sha256:test', 6,
                'sha256:test', 'sha256:test', 'test', 'test', 'sha256:test')""",
        encrypted_id,
        TEAM,
        env.actors["alice"].did,
        env.actors["bob"].did,
        env.actors["alice"].id,
        env.actors["bob"].id,
    )
    dashboard = {"X-Dashboard-Token": _make_jwt([TEAM])}
    for headers in (dashboard, {}):
        response = await env.client.get(f"/v1/teams/{TEAM}/messages", headers=headers)
        assert response.status_code == 404, response.text
        for item in (
            message_id,
            str(encrypted_id),
            "alice",
            "bob",
            "private subject",
            "private body",
        ):
            assert item not in response.text
        response = await env.client.get(f"/v1/messages/{message_id}", headers=headers)
        assert response.status_code == 401
    for item in (message_id, str(encrypted_id)):
        for actor in ("alice", "bob"):
            response = await _request(env, actor, "GET", f"/v1/messages/{item}")
            assert response.status_code == 200, response.text
            assert response.json()["message_id"] == item
        denied = await _request(env, "carol", "GET", f"/v1/messages/{item}")
        missing = await _request(env, "carol", "GET", f"/v1/messages/{uuid4()}")
        assert denied.status_code == missing.status_code == 404
        assert denied.json() == missing.json()
    inbox = await _request(env, "carol", "GET", "/v1/messages/inbox")
    assert inbox.status_code == 200
    assert inbox.json()["messages"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token,status", [(None, 401), ("invalid", 401), ("wrong_team", 403)]
)
async def test_public_team_activity_requires_verified_dashboard_token(
    registered_privacy_app, token, status
):
    env = registered_privacy_app
    # Prove the real registry exposes this team's directory publicly.
    assert (await env.client.get(f"/v1/teams/{TEAM}/agents")).status_code == 200
    if token == "wrong_team":
        token = _make_jwt(["other:example.test"])
    headers = {"X-Dashboard-Token": token} if token else {}
    async with env.client.stream(
        "GET", f"/v1/teams/{TEAM}/events/stream", headers=headers
    ) as response:
        assert response.status_code == status


@pytest.mark.asyncio
async def test_team_stream_suppresses_old_publishers_and_keeps_task_activity(
    registered_privacy_app,
):
    env = registered_privacy_app
    async with env.client.stream(
        "GET",
        f"/v1/teams/{TEAM}/events/stream",
        headers={
            "X-Dashboard-Token": _make_jwt([TEAM]),
        },
    ) as response:
        assert response.status_code == 200
        lines = response.aiter_lines()
        assert (await _next_event(lines))["type"] == "connected"
        assert (await _next_event(lines))["type"] == "snapshot"
        for mode in ("legacy_plaintext_v1", "encrypted_v2"):
            for event_type in (
                "message.sent",
                "message.delivered",
                "message.acknowledged",
                "chat.message_sent",
            ):
                await env.redis.publish(
                    team_events_channel_name(TEAM),
                    json.dumps(
                        {
                            "type": event_type,
                            "team_id": TEAM,
                            "content_mode": mode,
                            "from_alias": "alice",
                            "to_alias": "bob",
                            "subject": "private subject",
                            "preview": "private chat",
                            "message_id": str(uuid4()),
                        }
                    ),
                )
        control = {
            "type": "task.created",
            "team_id": TEAM,
            "task_ref": "privacy-aaaa",
            "title": "Public work",
        }
        await env.redis.publish(team_events_channel_name(TEAM), json.dumps(control))
        assert await _next_event(lines) == control


@pytest.mark.asyncio
async def test_real_sends_keep_mutation_callbacks_and_participant_reads(
    registered_privacy_app,
):
    env = registered_privacy_app
    async with env.redis.pubsub() as pubsub:
        await pubsub.subscribe(team_events_channel_name(TEAM))
        await pubsub.get_message(timeout=1)  # subscription acknowledgement
        message_id = await _seed_mail(env)
        chat = await _request(
            env,
            "alice",
            "POST",
            "/v1/chat/sessions",
            {
                "to_dids": [env.actors["bob"].did],
                "message": "private chat",
            },
        )
        assert chat.status_code == 200, chat.text
        session_id = chat.json()["session_id"]
        ack = await _request(env, "bob", "POST", f"/v1/messages/{message_id}/ack")
        assert ack.status_code == 200, ack.text
        events = {kind: context for kind, context in env.dispatched}
        for kind in ("message.sent", "chat.message_sent"):
            assert events[kind]["from_agent_id"] == str(env.actors["alice"].id)
        assert "message.acknowledged" in events
        # A sentinel after the completed sends proves the actual publisher queue
        # has no mail/chat events, rather than relying on a timed empty read.
        await env.redis.publish(team_events_channel_name(TEAM), '{"type":"sentinel"}')
        received = await pubsub.get_message(ignore_subscribe_messages=True, timeout=2)
        assert received is not None
        assert json.loads(received["data"]) == {"type": "sentinel"}
    for actor in ("alice", "bob", "carol"):
        conversations = await _request(env, actor, "GET", "/v1/conversations")
        assert conversations.status_code == 200, conversations.text
        history = await _request(
            env, actor, "GET", f"/v1/chat/sessions/{session_id}/messages"
        )
        if actor == "carol":
            assert history.status_code in (403, 404)
            assert "private chat" not in history.text
            assert session_id not in conversations.text
        else:
            assert history.status_code == 200, history.text
            assert "private chat" in history.text
            assert session_id in conversations.text
        for path in ("/v1/chat/pending", "/v1/chat/sessions"):
            result = await _request(env, actor, "GET", path)
            assert result.status_code == 200, result.text
            if actor == "carol":
                assert session_id not in result.text
                assert "private chat" not in result.text
            elif actor == "bob" or path == "/v1/chat/sessions":
                assert session_id in result.text


@pytest.mark.asyncio
async def test_agent_event_snapshot_stays_participant_scoped(registered_privacy_app):
    env = registered_privacy_app
    message_id = await _seed_mail(env)
    # An elapsed polling deadline still returns the initial participant-scoped
    # snapshot, making both positive and negative reads finite and deterministic.
    deadline = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    for alias in ("bob", "carol"):
        actor = env.actors[alias]
        headers = _signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate)
        response = await env.client.get(
            "/v1/events/stream", params={"deadline": deadline}, headers=headers
        )
        assert response.status_code == 200, response.text
        if alias == "bob":
            assert message_id in response.text
            assert "private subject" in response.text
        else:
            assert message_id not in response.text
            assert "private subject" not in response.text
    dashboard = await env.client.get(
        "/v1/events/stream",
        params={"deadline": deadline},
        headers={
            "X-Dashboard-Token": _make_jwt([TEAM]),
        },
    )
    assert dashboard.status_code == 401


@pytest.mark.asyncio
async def test_public_usage_requires_token_and_keeps_aggregate(registered_privacy_app):
    env = registered_privacy_app
    await _seed_mail(env)
    response = await env.client.get("/v1/usage", params={"team_id": TEAM})
    assert response.status_code == 401
    response = await env.client.get(
        "/v1/usage",
        params={"team_id": TEAM},
        headers={
            "X-Dashboard-Token": _make_jwt([TEAM]),
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["messages_sent"] == 1
    assert "private subject" not in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("alias", ["bob", "carol"])
@pytest.mark.parametrize("specific_workspace", [False, True])
async def test_status_stream_keeps_mail_private_and_team_tasks_visible(
    registered_privacy_app, alias, specific_workspace
):
    env = registered_privacy_app
    actor = env.actors[alias]
    bob_workspace = str(env.actors["bob"].workspace)
    headers = _signed_team_headers(actor.sk, actor.did, TEAM, actor.certificate)
    params = {"workspace_id": bob_workspace} if specific_workspace else {}
    async with env.client.stream(
        "GET", "/v1/status/stream", headers=headers, params=params
    ) as response:
        assert response.status_code == 200
        # Await the actual Redis subscription before sending; no mocked timing.
        channel = f"events:{bob_workspace}"
        async with asyncio.timeout(5):
            while not (await env.redis.pubsub_numsub(channel))[0][1]:
                await asyncio.sleep(0.01)
        message_id = await _seed_mail(env)
        # The legacy status stream consumes workspace-shaped events from
        # embedding/older publishers; current mail hooks use agent-ID channels.
        await publish_event(
            env.redis,
            MessageDeliveredEvent(
                workspace_id=bob_workspace,
                message_id=message_id,
                subject="private subject",
            ),
        )
        await publish_event(
            env.redis,
            ChatMessageEvent(
                workspace_id=bob_workspace,
                session_id="private-session",
                message_id="private-chat-id",
            ),
        )
        await publish_event(
            env.redis,
            TaskCreatedEvent(
                workspace_id=bob_workspace,
                task_ref="privacy-control",
                title="Team work",
            ),
        )
        lines = response.aiter_lines()
        event = await _next_event(lines)
        if alias == "bob":
            assert event["type"] == "message.delivered"
            assert event["message_id"] == message_id
            assert event["subject"] == "private subject"
            event = await _next_event(lines)
            assert event["type"] == "chat.message_sent"
            event = await _next_event(lines)
        assert event["type"] == "task.created"
        assert event["task_ref"] == "privacy-control"


@pytest.mark.asyncio
@pytest.mark.parametrize("colliding_workspace", [False, True])
async def test_embedded_public_status_reader_never_gets_messaging(
    registered_privacy_app, colliding_workspace, monkeypatch
):
    """Exercise the real embedded route with its host-supplied public identity.

    The standalone app does not authenticate public principals. The host's
    authentication bridge is tested by the embedding application, not mocked here.
    """
    env = registered_privacy_app
    actor_id = "00000000-0000-0000-0000-000000000001"
    workspace_id = str(env.actors["bob"].workspace)
    if colliding_workspace:
        _, _, did = _make_keypair()
        await env.db.execute(
            "INSERT INTO {{tables.agents}} (agent_id, team_id, did_key, alias, inbound_mode) "
            "VALUES ($1, $2, $3, 'public-collision', 'open')",
            UUID(actor_id),
            TEAM,
            did,
        )
        workspace_id = str(uuid4())
        await env.db.execute(
            "INSERT INTO {{tables.workspaces}} (workspace_id, team_id, agent_id, alias) "
            "VALUES ($1, $2, $3, 'public-collision')",
            UUID(workspace_id),
            TEAM,
            UUID(actor_id),
        )
    # Observe this stream's own server acknowledgement, not a second
    # connection's count. Redis transport and the route's filters stay real.
    channel = f"events:{workspace_id}"
    subscribed = asyncio.Event()
    subscribe = PubSub.subscribe
    handle_message = PubSub.handle_message

    async def delayed_subscribe(pubsub, *channels, **kwargs):
        if not colliding_workspace and channel in channels:
            # Reproduce a cold start beyond the old five-second poll budget.
            await asyncio.sleep(6)
        return await subscribe(pubsub, *channels, **kwargs)

    async def observe_ack(pubsub, response, *args, **kwargs):
        result = await handle_message(pubsub, response, *args, **kwargs)
        if response[0] in ("subscribe", b"subscribe") and response[1] in (
            channel,
            channel.encode(),
        ):
            subscribed.set()
        return result

    monkeypatch.setattr(PubSub, "subscribe", delayed_subscribe)
    monkeypatch.setattr(PubSub, "handle_message", observe_ack)

    header = build_internal_auth_header_value(
        secret="disposable-embedding-test-secret",
        team_id=TEAM,
        principal_type="p",
        principal_id="anonymous",
        actor_id=actor_id,
    )
    incoming = asyncio.Queue()
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/v1/status/stream",
            "app": env.app,
            "headers": [(b"x-aweb-auth", header.encode())],
        },
        receive=incoming.get,
    )
    identity = TeamIdentity(
        team_id=TEAM,
        alias="",
        did_key="",
        did_aw="",
        address="",
        agent_id=actor_id,
        identity_scope="local",
        certificate_id="",
    )
    response = await status_stream(
        request,
        workspace_id=None,
        repo=None,
        human_name=None,
        limit=200,
        event_types=None,
        redis=env.redis,
        db_infra=env.infra,
        identity=identity,
    )
    stream = response.body_iterator
    next_item = asyncio.create_task(anext(stream))
    subscription_ready = asyncio.create_task(subscribed.wait())
    try:
        done, _ = await asyncio.wait(
            {next_item, subscription_ready},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if next_item in done:
            pytest.fail(
                f"Stream ended before its subscription acknowledgement: {next_item.result()!r}"
            )
        for event in (
            MessageDeliveredEvent(workspace_id=workspace_id, subject="private subject"),
            ChatMessageEvent(workspace_id=workspace_id, session_id="private-session"),
            TaskCreatedEvent(workspace_id=workspace_id, task_ref="public-control"),
        ):
            await publish_event(env.redis, event)
        item = await asyncio.wait_for(next_item, 5)
        event = json.loads(item.removeprefix("data: "))
        assert event["type"] == "task.created"
        assert event["task_ref"] == "public-control"
    finally:
        for task in (next_item, subscription_ready):
            if not task.done():
                task.cancel()
        await asyncio.gather(next_item, subscription_ready, return_exceptions=True)
        await stream.aclose()


@pytest.mark.asyncio
async def test_agent_roster_masks_keys_bound_to_unverified_stable_identity(
    registered_privacy_app,
):
    """An unrelated global row must not invalidate a local caller's roster."""
    from awid.e2ee_keys import (
        build_encryption_key_assertion,
        validate_encryption_key_assertion,
    )
    from aweb.e2ee_messages import generate_x25519_keypair

    env = registered_privacy_app
    bob = env.actors["bob"]
    registered = await env.app.state.awid_registry_client.register_did(bob.did, bob.sk)
    await register_creator_chain(
        env,
        kind=IdentityKind.AGENT,
        stable_id=registered.did_aw,
        key=SigningKey(bob.sk),
    )
    await env.db.execute(
        "UPDATE {{tables.agents}} SET did_aw=$1, identity_scope='global' WHERE agent_id=$2",
        registered.did_aw,
        bob.id,
    )
    certificate = _encode_certificate(
        _make_certificate(
            env.team_sk,
            env.team_did,
            bob.did,
            team_id=TEAM,
            alias="bob",
            identity_scope="global",
            member_did_aw=registered.did_aw,
        )
    )
    _, public = generate_x25519_keypair()
    assertion = build_encryption_key_assertion(
        signing_key=bob.sk,
        identity_did=bob.did,
        identity_stable_id=registered.did_aw,
        encryption_public_key=public,
    )
    content = json.dumps(assertion).encode()
    published = await env.client.put(
        "/v1/agents/me/encryption-key",
        content=content,
        headers={
            **_signed_team_headers(bob.sk, bob.did, TEAM, certificate, content),
            "Content-Type": "application/json",
        },
    )
    assert published.status_code == 200, published.text
    alice = env.actors["alice"]
    for verified in (False, True):
        # Models the migration/reverification window after a key was published.
        await env.db.execute(
            "UPDATE {{tables.agents}} SET did_aw_verified_key=$1 WHERE agent_id=$2",
            bob.did if verified else None,
            bob.id,
        )
        response = await env.client.get(
            "/v1/agents",
            headers=_signed_team_headers(
                alice.sk,
                alice.did,
                TEAM,
                alice.certificate,
            ),
        )
        assert response.status_code == 200, response.text
        rows = response.json()["agents"]
        peer = next(row for row in rows if row["alias"] == "bob")
        assert peer["did_key"] == bob.did
        assert peer["did_aw"] == (registered.did_aw if verified else None)
        for row in rows:
            if row.get("encryption_key"):
                # Same identity-binding rule used by released aw's verifier.
                validate_encryption_key_assertion(
                    row["encryption_key"],
                    current_did_key=row["did_key"],
                    stable_id=row.get("did_aw"),
                    now=datetime.now(timezone.utc),
                )
        assert peer.get("encryption_key") == (
            published.json()["encryption_key"] if verified else None
        )
        marker = await env.db.fetch_one(
            "SELECT did_aw_verified_key FROM {{tables.agents}} WHERE agent_id=$1",
            bob.id,
        )
        assert marker["did_aw_verified_key"] == (bob.did if verified else None)
