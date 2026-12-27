from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import pytest
from awid.did import did_from_public_key
from awid.signing import canonical_json_bytes, sign_message
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from nacl.signing import SigningKey

import aweb.app_credentials as app_credentials
import aweb.routes.events as events_routes
from aweb.internal_auth import ProxyVerificationConfig
from aweb.app_events import current_app_events_for_agent
from aweb.app_registry import (
    AppEmitKey,
    AppEventType,
    get_active_app_emit_key,
    get_installed_app_event_type,
    list_installed_apps,
)
from aweb.installations import uninstall_installation_on
from aweb.internal_auth import build_internal_auth_header_value
from aweb.routes.events import router as events_router
from aweb.service_errors import ConflictError
from aweb.team_auth_deps import TeamIdentity
from tests.installation_fixtures import install_fixture_app as install_app
from member_rows import member_name_prefix

TEAM_ID = "backend:acme.com"
AGENT_ID = UUID("00000000-0000-0000-0000-000000000123")
DIGEST = "sha256:" + "c" * 64


class _DbShim:
    def __init__(self, aweb_db) -> None:
        self._db = aweb_db

    def get_manager(self, name: str = "aweb"):
        return self._db


class _FakeSSERequest:
    async def is_disconnected(self):
        return False


def _cached_body_receive(body: bytes):
    replayed = False

    async def _receive():
        nonlocal replayed
        if not replayed:
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    return _receive


def _build_events_app(aweb_db, *, public_origin: str = "http://test") -> FastAPI:
    app = FastAPI()
    ProxyVerificationConfig.capture().install(app)
    app.include_router(events_router)
    app.state.db = _DbShim(aweb_db)
    app.state.redis = object()
    app.state.public_origin = public_origin

    @app.middleware("http")
    async def cache_body_middleware(request, call_next):
        body = await request.body()
        request.state.cached_body = body
        request.state.body_sha256 = hashlib.sha256(body).hexdigest()
        request._receive = _cached_body_receive(body)
        return await call_next(request)

    return app


async def _fake_actionable_chat(*args, **kwargs):
    return []


async def _fake_team_identity(request, db_infra) -> TeamIdentity:
    return TeamIdentity(
        team_id=TEAM_ID,
        alias="alice",
        did_key="did:key:z6Mkalice",
        did_aw="did:aw:alice",
        address="acme.com/alice",
        agent_id=str(AGENT_ID),
        identity_scope="global",
        certificate_id="cert-001",
    )


async def _seed_team_and_agent(
    aweb_db,
    *,
    team_id: str = TEAM_ID,
    agent_id: UUID = AGENT_ID,
    alias: str = "alice",
) -> None:
    team_name, namespace = team_id.split(":", 1)
    await aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ($1, $2, $3, 'did:key:z6Mkteam')
        ON CONFLICT DO NOTHING
        """,
        team_id,
        namespace,
        team_name,
    )
    await aweb_db.execute(
        """
        INSERT INTO {{tables.agents}} (
            agent_id, team_id, did_key, alias, human_name, status, identity_scope, inbound_mode, name_prefix
        )
        VALUES ($1, $2, 'did:key:z6Mk' || $3, $3, initcap($3), 'active', 'global', 'open', $4)
        ON CONFLICT DO NOTHING
        """,
        agent_id,
        team_id,
        alias,
        member_name_prefix(alias),
    )


def _make_app_keypair():
    signing_key = SigningKey.generate()
    did_key = did_from_public_key(bytes(signing_key.verify_key))
    return bytes(signing_key), did_key


async def _install_folio(
    aweb_db,
    *,
    did_key: str,
    team_id: str = TEAM_ID,
    kid: str = "emit-1",
    digest: str = DIGEST,
) -> None:
    await install_app(
        aweb_db,
        team_id=team_id,
        app_id="folio",
        origin="https://folio.aweb.ai",
        app_version="1.x",
        manifest_version=1,
        digest=digest,
        granted_scopes=["folio:read"],
        installed_by_agent_id=str(AGENT_ID),
        event_types=[
            AppEventType(type="doc.changed", default_delivery_intent="wake"),
            AppEventType(type="asset.video.status", default_delivery_intent="ambient"),
        ],
        emit_keys=[AppEmitKey(kid=kid, did_key=did_key)],
    )


def _signed_app_headers(
    *,
    signing_key: bytes,
    did_key: str,
    body: bytes,
    path: str = "/v1/events/app",
    team_id: str = TEAM_ID,
    app_id: str = "folio",
    kid: str = "emit-1",
    aud: str = "http://test",
):
    timestamp = datetime.now(timezone.utc).isoformat()
    canonical = canonical_json_bytes(
        {
            "v": 1,
            "auth": "app-event",
            "aud": aud,
            "method": "POST",
            "path": path,
            "team_id": team_id,
            "app_id": app_id,
            "kid": kid,
            "did_key": did_key,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "timestamp": timestamp,
        }
    )
    return {
        "Authorization": f"AWEB-App DIDKey {did_key} {sign_message(signing_key, canonical)}",
        "X-AWEB-App-ID": app_id,
        "X-AWEB-App-Key-ID": kid,
        "X-AWEB-Team-ID": team_id,
        "X-AWEB-Timestamp": timestamp,
        "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(canonical)
        .decode()
        .rstrip("="),
        "Content-Type": "application/json",
    }


def _app_emit_vector_case() -> dict:
    vectors_path = (
        Path(__file__).resolve().parents[2]
        / "cli"
        / "go"
        / "internal"
        / "conformance"
        / "vectors"
        / "app-emit-credential-v1.json"
    )
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    assert vectors["schema"] == "aweb.app-emit-credential.v1"
    return vectors["cases"][0]


@pytest.mark.asyncio
async def test_app_event_emit_accepts_shared_conformance_vector(
    aweb_cloud_db, monkeypatch
):
    """Core verifier consumes the same byte-freeze vector as the CLI signer."""

    case = _app_emit_vector_case()
    payload = case["payload"]
    body = case["body"].encode()
    canonical = case["canonical_payload"].encode()
    assert canonical_json_bytes(payload) == canonical
    assert (
        base64.urlsafe_b64encode(canonical).decode().rstrip("=")
        == case["signed_payload_b64url"]
    )
    assert hashlib.sha256(body).hexdigest() == payload["body_sha256"]

    # The vector timestamp is fixed for byte parity; this test exercises the
    # verifier bytes/signature path and separately leaves freshness covered by
    # the dedicated stale-timestamp negative vector and route checks.
    monkeypatch.setattr(
        app_credentials, "enforce_timestamp_skew", lambda _timestamp: None
    )
    app = _build_events_app(aweb_cloud_db.aweb_db, public_origin=payload["aud"])
    await _seed_team_and_agent(aweb_cloud_db.aweb_db, team_id=payload["team_id"])
    await _install_folio(
        aweb_cloud_db.aweb_db,
        team_id=payload["team_id"],
        kid=payload["kid"],
        did_key=payload["did_key"],
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url=payload["aud"]
    ) as client:
        resp = await client.post(
            payload["path"],
            content=body,
            headers={
                "Authorization": f"AWEB-App DIDKey {payload['did_key']} {case['signature_b64']}",
                "X-AWEB-App-ID": payload["app_id"],
                "X-AWEB-App-Key-ID": payload["kid"],
                "X-AWEB-Team-ID": payload["team_id"],
                "X-AWEB-Timestamp": payload["timestamp"],
                "X-AWEB-Signed-Payload": case["signed_payload_b64url"],
                "Content-Type": "application/json",
            },
        )

    assert resp.status_code == 200, resp.text
    assert resp.json()["team_id"] == payload["team_id"]
    assert resp.json()["app_id"] == payload["app_id"]
    assert resp.json()["type"] == json.loads(case["body"])["type"]


@pytest.mark.asyncio
async def test_app_event_emit_binds_api_mount_root_path(aweb_cloud_db, monkeypatch):
    """App-event auth uses the same root_path-aware request target as team auth."""

    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    signing_key, did_key = _make_app_keypair()
    app = _build_events_app(aweb_cloud_db.aweb_db)
    await _seed_team_and_agent(aweb_cloud_db.aweb_db)
    await _install_folio(aweb_cloud_db.aweb_db, did_key=did_key)
    body = json.dumps(
        {"type": "folio/doc.changed", "resource_ref": "pitch", "payload": {}},
        separators=(",", ":"),
    ).encode()

    async with AsyncClient(
        transport=ASGITransport(app=app, root_path="/api"),
        base_url="http://test/api",
    ) as client:
        resp = await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=signing_key,
                did_key=did_key,
                body=body,
                path="/api/v1/events/app",
            ),
        )

    assert resp.status_code == 200, resp.text
    assert resp.json()["type"] == "folio/doc.changed"


@pytest.mark.asyncio
async def test_app_event_subscriptions_default_intent_and_matching(
    aweb_cloud_db, monkeypatch
):
    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    monkeypatch.setattr(
        events_routes, "_current_actionable_chat", _fake_actionable_chat
    )
    signing_key, did_key = _make_app_keypair()
    app = _build_events_app(aweb_cloud_db.aweb_db)
    await _seed_team_and_agent(aweb_cloud_db.aweb_db)
    await _install_folio(aweb_cloud_db.aweb_db, did_key=did_key)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        sub_resp = await client.post(
            "/v1/events/subscriptions",
            json={"type": "folio/doc.changed", "resource_ref": "pitch"},
        )
        body = json.dumps(
            {
                "type": "folio/doc.changed",
                "resource_ref": "pitch",
                "delivery_intent": "ambient",
                "payload": {"version": "7"},
            },
            separators=(",", ":"),
        ).encode()
        emit_resp = await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=signing_key, did_key=did_key, body=body
            ),
        )

    stream = events_routes._sse_agent_events(
        request=_FakeSSERequest(),
        db=_DbShim(aweb_cloud_db.aweb_db),
        redis=object(),
        team_id=TEAM_ID,
        agent_id=str(AGENT_ID),
        identity=await _fake_team_identity(None, None),
        deadline=datetime.now(timezone.utc) + timedelta(milliseconds=50),
    )
    chunks = [await anext(stream), await anext(stream), await anext(stream)]
    await stream.aclose()

    assert sub_resp.status_code == 200, sub_resp.text
    assert sub_resp.json()["delivery_intent"] == "wake"
    assert emit_resp.status_code == 200, emit_resp.text
    assert emit_resp.json()["app_id"] == "folio"
    stream_text = "".join(chunks)
    assert "event: app_event" in stream_text
    assert '"delivery_intent": "wake"' in stream_text

    events = await current_app_events_for_agent(
        aweb_cloud_db.aweb_db,
        team_id=TEAM_ID,
        agent_id=str(AGENT_ID),
    )
    assert len(events) == 1
    assert events[0]["app_event_type"] == "folio/doc.changed"
    assert events[0]["delivery_intent"] == "wake"
    assert events[0]["producer_delivery_intent"] == "ambient"
    assert events[0]["payload"] == {"version": "7"}


@pytest.mark.asyncio
async def test_app_event_emit_rejects_uninstalled_or_wrong_namespace(
    aweb_cloud_db, monkeypatch
):
    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    signing_key, did_key = _make_app_keypair()
    app = _build_events_app(aweb_cloud_db.aweb_db)
    await _seed_team_and_agent(aweb_cloud_db.aweb_db)
    await _install_folio(aweb_cloud_db.aweb_db, did_key=did_key)

    body = json.dumps(
        {"type": "other/doc.changed", "resource_ref": "pitch", "payload": {}},
        separators=(",", ":"),
    ).encode()
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=signing_key, did_key=did_key, body=body
            ),
        )

    assert resp.status_code == 403
    assert "own event namespace" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_app_event_emit_key_is_scoped_to_team_pinned_digest(
    aweb_cloud_db, monkeypatch
):
    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    old_signing_key, old_did_key = _make_app_keypair()
    new_signing_key, new_did_key = _make_app_keypair()
    app = _build_events_app(aweb_cloud_db.aweb_db)
    await _seed_team_and_agent(aweb_cloud_db.aweb_db)
    await _seed_team_and_agent(aweb_cloud_db.aweb_db, team_id="frontend:acme.com")
    await _install_folio(
        aweb_cloud_db.aweb_db, did_key=old_did_key, digest="sha256:" + "c" * 64
    )
    await _install_folio(
        aweb_cloud_db.aweb_db,
        team_id="frontend:acme.com",
        did_key=new_did_key,
        digest="sha256:" + "d" * 64,
    )

    body = json.dumps(
        {"type": "folio/doc.changed", "resource_ref": "pitch", "payload": {}},
        separators=(",", ":"),
    ).encode()
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        stale_key_resp = await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=new_signing_key, did_key=new_did_key, body=body
            ),
        )
        pinned_key_resp = await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=old_signing_key, did_key=old_did_key, body=body
            ),
        )

    assert stale_key_resp.status_code == 403, stale_key_resp.text
    assert "App emit key is not registered" in stale_key_resp.json()["detail"]
    assert pinned_key_resp.status_code == 200, pinned_key_resp.text


@pytest.mark.asyncio
async def test_a_revoked_emit_key_stays_revoked_when_a_new_digest_lists_it_again(
    aweb_cloud_db, monkeypatch
):
    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    db = aweb_cloud_db.aweb_db
    signing_key, did_key = _make_app_keypair()
    await _seed_team_and_agent(db)
    await _install_folio(db, did_key=did_key, digest="sha256:" + "c" * 64)
    await db.execute(
        "UPDATE {{tables.team_app_emit_keys}} SET revoked_at = NOW() WHERE team_id = $1 AND key_id = 'emit-1'",
        TEAM_ID,
    )

    await _install_folio(db, did_key=did_key, digest="sha256:" + "d" * 64)

    assert (
        await get_active_app_emit_key(
            db, team_id=TEAM_ID, app_id="folio", kid="emit-1", did_key=did_key
        )
        is None
    )
    body = json.dumps(
        {"type": "folio/doc.changed", "resource_ref": "pitch", "payload": {}},
        separators=(",", ":"),
    ).encode()
    async with AsyncClient(
        transport=ASGITransport(app=_build_events_app(db)), base_url="http://test"
    ) as client:
        response = await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=signing_key, did_key=did_key, body=body
            ),
        )
    assert response.status_code == 403, response.text


@pytest.mark.asyncio
async def test_subscription_get_accepts_internal_gateway_auth(
    aweb_cloud_db, monkeypatch
):
    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    signing_key, did_key = _make_app_keypair()
    await _seed_team_and_agent(aweb_cloud_db.aweb_db)
    await _install_folio(aweb_cloud_db.aweb_db, did_key=did_key)
    secret = "test-internal-secret"
    user_id = "00000000-0000-0000-0000-000000000999"
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "true")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)
    app = _build_events_app(aweb_cloud_db.aweb_db)
    auth = build_internal_auth_header_value(
        secret=secret,
        team_id=TEAM_ID,
        principal_type="u",
        principal_id=user_id,
        actor_id=str(AGENT_ID),
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        created = await client.post(
            "/v1/events/subscriptions",
            json={"type": "folio/doc.changed", "delivery_intent": "ambient"},
        )
        listed = await client.get(
            "/v1/events/subscriptions",
            headers={
                "X-AWEB-Auth": auth,
                "X-Team-ID": TEAM_ID,
                "X-User-ID": user_id,
                "X-AWEB-Actor-ID": str(AGENT_ID),
            },
        )

    assert created.status_code == 200, created.text
    assert listed.status_code == 200, listed.text
    assert listed.json()["subscriptions"][0]["type"] == "folio/doc.changed"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state", ["retired", "archived", "deleted", "removed", "absent"]
)
async def test_subscription_get_refuses_a_forwarded_actor_that_is_not_an_active_member(
    aweb_cloud_db, monkeypatch, state
):
    """The gateway forwards a read for an agent that is not an active member of the team: one whose
    row has another status with deleted_at NULL, one that is soft-deleted, or one with no row."""
    monkeypatch.setattr(events_routes, "get_team_identity", _fake_team_identity)
    await _seed_team_and_agent(aweb_cloud_db.aweb_db)
    secret = "test-internal-secret"
    user_id = "00000000-0000-0000-0000-000000000999"
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "true")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)
    app = _build_events_app(aweb_cloud_db.aweb_db)
    actor_id = str(AGENT_ID)
    if state == "absent":
        actor_id = "00000000-0000-0000-0000-000000000777"
    elif state == "removed":
        await aweb_cloud_db.aweb_db.execute(
            "UPDATE {{tables.agents}} SET deleted_at = NOW() WHERE agent_id = $1",
            AGENT_ID,
        )
    else:
        await aweb_cloud_db.aweb_db.execute(
            "UPDATE {{tables.agents}} SET status = $2 WHERE agent_id = $1",
            AGENT_ID,
            state,
        )
    auth = build_internal_auth_header_value(
        secret=secret,
        team_id=TEAM_ID,
        principal_type="u",
        principal_id=user_id,
        actor_id=actor_id,
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        listed = await client.get(
            "/v1/events/subscriptions",
            headers={
                "X-AWEB-Auth": auth,
                "X-Team-ID": TEAM_ID,
                "X-User-ID": user_id,
                "X-AWEB-Actor-ID": actor_id,
            },
        )

    assert listed.status_code == 403, listed.text


@pytest.mark.asyncio
async def test_an_agent_takes_back_only_its_own_subscription(
    aweb_cloud_db, monkeypatch
):
    db = aweb_cloud_db.aweb_db
    bob = UUID("00000000-0000-0000-0000-000000000778")
    asks = AGENT_ID

    async def identity(request, db_infra):
        return replace(await _fake_team_identity(request, db_infra), agent_id=str(asks))

    monkeypatch.setattr(events_routes, "get_team_identity", identity)
    _, did_key = _make_app_keypair()
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    await _seed_team_and_agent(db, agent_id=bob, alias="bob")
    await _install_folio(db, did_key=did_key)
    path = "/v1/events/subscriptions"
    kind = {"type": "folio/doc.changed"}

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:

        async def subscribe(**resource):
            made = await client.post(path, json=kind | resource)
            assert made.status_code == 200, made.text

        async def take_back(**resource):
            answer = await client.delete(path, params=kind | resource)
            return answer.status_code, answer.json()

        async def resources():
            listed = await client.get(path)
            return [s["resource_ref"] for s in listed.json()["subscriptions"]]

        await subscribe()
        await subscribe(resource_ref="pitch")
        asks = bob
        await subscribe(resource_ref="his")
        asks = AGENT_ID

        absent = (404, {"detail": "subscription_not_found"})
        assert await take_back(resource_ref="his") == absent
        assert await take_back(resource_ref="nowhere") == absent
        status, gone = await take_back()
        assert (status, gone["resource_ref"]) == (200, None), gone
        assert await take_back() == absent
        assert await resources() == ["pitch"]
        # The team's uninstall of the app leaves none that can't be taken back.
        async with db.transaction() as tx:
            await uninstall_installation_on(
                tx, team_id=TEAM_ID, app_id="folio", expected_generation=1
            )
        status, gone = await take_back(resource_ref="pitch")
        assert (status, gone["resource_ref"]) == (200, "pitch"), gone
        assert await resources() == []
        asks = bob
        assert await resources() == ["his"]


async def _emit_doc_changed(
    app, *, signing_key: bytes, did_key: str, team_id: str, kid: str
):
    body = json.dumps(
        {"type": "folio/doc.changed", "resource_ref": "pitch", "payload": {}},
        separators=(",", ":"),
    ).encode()
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        return await client.post(
            "/v1/events/app",
            content=body,
            headers=_signed_app_headers(
                signing_key=signing_key,
                did_key=did_key,
                body=body,
                team_id=team_id,
                kid=kid,
            ),
        )


OTHER_TEAM_ID = "frontend:acme.com"


@pytest.mark.asyncio
async def test_emit_keys_are_scoped_to_the_installing_team(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    await _seed_team_and_agent(db, team_id=OTHER_TEAM_ID)
    team_key, team_did = _make_app_keypair()
    other_key, other_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="emit-1")
    await _install_folio(db, team_id=OTHER_TEAM_ID, did_key=other_did, kid="emit-2")

    other_key_in_team = await _emit_doc_changed(
        app, signing_key=other_key, did_key=other_did, team_id=TEAM_ID, kid="emit-2"
    )
    own_key_in_team = await _emit_doc_changed(
        app, signing_key=team_key, did_key=team_did, team_id=TEAM_ID, kid="emit-1"
    )
    other_key_in_other_team = await _emit_doc_changed(
        app,
        signing_key=other_key,
        did_key=other_did,
        team_id=OTHER_TEAM_ID,
        kid="emit-2",
    )

    assert other_key_in_team.status_code == 403, other_key_in_team.text
    assert own_key_in_team.status_code == 200, own_key_in_team.text
    assert other_key_in_other_team.status_code == 200, other_key_in_other_team.text


@pytest.mark.asyncio
async def test_another_team_reusing_a_key_id_leaves_the_registered_key_in_place(
    aweb_cloud_db,
):
    db = aweb_cloud_db.aweb_db
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    await _seed_team_and_agent(db, team_id=OTHER_TEAM_ID)
    team_key, team_did = _make_app_keypair()
    other_key, other_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="emit-1")
    await _install_folio(db, team_id=OTHER_TEAM_ID, did_key=other_did, kid="emit-1")

    registered = await _emit_doc_changed(
        app, signing_key=team_key, did_key=team_did, team_id=TEAM_ID, kid="emit-1"
    )
    replacement = await _emit_doc_changed(
        app, signing_key=other_key, did_key=other_did, team_id=TEAM_ID, kid="emit-1"
    )

    assert registered.status_code == 200, registered.text
    assert replacement.status_code == 403, replacement.text


@pytest.mark.asyncio
async def test_install_refuses_a_different_key_for_a_registered_key_id(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    team_key, team_did = _make_app_keypair()
    _, replacement_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="emit-1")

    with pytest.raises(ConflictError):
        await _install_folio(db, did_key=replacement_did, kid="emit-1")
    with pytest.raises(ConflictError):
        await _install_folio(
            db, did_key=replacement_did, kid="emit-1", digest="sha256:" + "d" * 64
        )

    still_registered = await _emit_doc_changed(
        app, signing_key=team_key, did_key=team_did, team_id=TEAM_ID, kid="emit-1"
    )
    assert still_registered.status_code == 200, still_registered.text


@pytest.mark.asyncio
async def test_reinstall_with_the_same_key_is_accepted(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    team_key, team_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="emit-1")
    await _install_folio(db, did_key=team_did, kid="emit-1")

    resp = await _emit_doc_changed(
        app, signing_key=team_key, did_key=team_did, team_id=TEAM_ID, kid="emit-1"
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_reinstall_does_not_reactivate_a_revoked_emit_key(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    team_key, team_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="emit-1")
    await db.execute(
        """
        UPDATE {{tables.team_app_emit_keys}} SET revoked_at = NOW()
        WHERE team_id = $1 AND app_id = 'folio' AND key_id = 'emit-1'
        """,
        TEAM_ID,
    )

    await _install_folio(db, did_key=team_did, kid="emit-1")

    resp = await _emit_doc_changed(
        app, signing_key=team_key, did_key=team_did, team_id=TEAM_ID, kid="emit-1"
    )
    assert resp.status_code == 403, resp.text


@pytest.mark.asyncio
async def test_another_teams_bytes_cannot_replace_this_teams_derived_keys(
    aweb_cloud_db,
):
    db = aweb_cloud_db.aweb_db
    app = _build_events_app(db)
    await _seed_team_and_agent(db)
    await _seed_team_and_agent(db, team_id=OTHER_TEAM_ID)
    team_key, team_did = _make_app_keypair()
    other_key, other_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="folio:emit-1")
    await _install_folio(
        db, team_id=OTHER_TEAM_ID, did_key=other_did, kid="folio:emit-1"
    )

    registered = await _emit_doc_changed(
        app, signing_key=team_key, did_key=team_did, team_id=TEAM_ID, kid="folio:emit-1"
    )
    replacement = await _emit_doc_changed(
        app,
        signing_key=other_key,
        did_key=other_did,
        team_id=TEAM_ID,
        kid="folio:emit-1",
    )

    assert registered.status_code == 200, registered.text
    assert replacement.status_code == 403, replacement.text


@pytest.mark.asyncio
async def test_event_declarations_are_scoped_to_the_installing_team(aweb_cloud_db):
    db = aweb_cloud_db.aweb_db
    await _seed_team_and_agent(db)
    await _seed_team_and_agent(db, team_id=OTHER_TEAM_ID)
    _, team_did = _make_app_keypair()
    _, other_did = _make_app_keypair()
    await _install_folio(db, did_key=team_did, kid="emit-1")
    await install_app(
        db,
        team_id=OTHER_TEAM_ID,
        app_id="folio",
        origin="https://folio.aweb.ai",
        app_version="9.9",
        manifest_version=1,
        digest=DIGEST,
        granted_scopes=["folio:read"],
        event_types=[
            AppEventType(
                type="doc.changed",
                default_delivery_intent="steer",
                description="changed",
            ),
            AppEventType(type="extra.type", default_delivery_intent="steer"),
        ],
        emit_keys=[AppEmitKey(kid="emit-2", did_key=other_did)],
    )

    team_declared = await get_installed_app_event_type(
        db, team_id=TEAM_ID, app_id="folio", local_event_type="doc.changed"
    )
    team_extra = await get_installed_app_event_type(
        db, team_id=TEAM_ID, app_id="folio", local_event_type="extra.type"
    )
    other_extra = await get_installed_app_event_type(
        db, team_id=OTHER_TEAM_ID, app_id="folio", local_event_type="extra.type"
    )
    team_apps = await list_installed_apps(db, team_id=TEAM_ID)

    assert team_declared["default_delivery_intent"] == "wake"
    assert team_extra is None
    assert other_extra is not None
    assert team_apps[0].app_version == "1.x"
