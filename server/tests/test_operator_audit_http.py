"""Operator audit through real HTTP, AWID, PostgreSQL and Redis."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
import test_app_manifest_fetch as manifest_fixture

from awid.signing import canonical_json_bytes, sign_message
from aweb.app_registry import get_installation_on
from aweb.installations import install_verified_manifest_on
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_identity_grants import _grant_headers
from test_messages_http import _make_keypair, _signed_team_headers

origin = manifest_fixture.origin
__all__ = ["origin", "privacy_app"]


async def _request(env, method, path, body=None, *, version=1):
    actor = env.actors["alice"]
    content = json.dumps(body).encode() if body is not None else b""
    headers = _signed_team_headers(
        actor.sk, actor.did, TEAM, actor.certificate, content
    )
    if version == 2:
        payload = canonical_json_bytes(
            {
                "v": 2,
                "aud": str(env.client.base_url).rstrip("/"),
                "method": method,
                "path": path,
                "team_id": TEAM,
                "timestamp": headers["X-AWEB-Timestamp"],
                "body_sha256": hashlib.sha256(content).hexdigest(),
            }
        )
        headers["X-AWEB-Signed-Payload"] = (
            base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
        )
        headers["Authorization"] = (
            f"DIDKey {actor.did} {sign_message(actor.sk, payload)}"
        )
    headers["Content-Type"] = "application/json"
    return await env.client.request(method, path, content=content, headers=headers)


async def _audit_rows(env):
    return await env.db.fetch_all(
        "SELECT * FROM {{tables.audit_log}} WHERE event_type LIKE 'apps.%' "
        "ORDER BY created_at, id"
    )


async def _allow_every_install_admin(tx, subject, *, action, app_id, **_context):
    return True


@pytest_asyncio.fixture
async def installed(privacy_app, origin):
    """A real installation of the fixture app, uninstallable by an allowed admin."""
    env = privacy_app
    env.app.state.install_admin_policy = _allow_every_install_admin
    origin.publish(origin.manifest())
    evidence = await origin.fetcher.fetch(origin.url)
    async with env.db.transaction() as tx:
        row = await install_verified_manifest_on(
            tx, team_id=TEAM, fetched=evidence, granted_scopes=["fixture:read"]
        )
    return row["generation"]


async def _installation_state(env):
    async with env.db.transaction() as tx:
        row = await get_installation_on(tx, team_id=TEAM, app_id="fixture")
    return row["state"]


UNINSTALL = "/v1/apps/fixture/uninstall"


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [1, 2])
async def test_sensitive_success_writes_one_attributed_row_per_operation(
    privacy_app, installed, version
):
    env = privacy_app
    env.app.state.public_origin = str(env.client.base_url).rstrip("/")
    uninstalled = await _request(
        env, "POST", UNINSTALL, {"expected_generation": installed}, version=version
    )
    assert uninstalled.status_code == 200, uninstalled.text
    assert uninstalled.json()["state"] == "uninstalled"
    rows = await _audit_rows(env)
    assert [r["event_type"] for r in rows] == ["apps.uninstall"]
    assert [r["resource"] for r in rows] == ["app:fixture"]
    assert rows[0]["request_id"] is not None
    for row in rows:
        assert row["team_id"] == TEAM
        assert row["actor_did_key"] == env.actors["alice"].did
        assert row["actor_user_id"] is None and row["actor_grant_id"] is None
        assert (
            row["principal_type"] == "c" and row["auth_mode"] == f"team_auth_v{version}"
        )
        assert row["outcome"] == "success" and row["created_at"] <= datetime.now(
            timezone.utc
        )
        assert row["details"] is None


OPERATIONS = [
    ("POST", UNINSTALL, {"expected_generation": 1}, "apps.uninstall"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body,action", OPERATIONS)
async def test_verified_but_unconnected_refusal_has_one_denied_row(
    privacy_app, method, path, body, action
):
    env = privacy_app
    await env.db.execute(
        "UPDATE {{tables.agents}} SET deleted_at=NOW() WHERE agent_id=$1",
        env.actors["alice"].id,
    )
    response = await _request(env, method, path, body)
    assert response.status_code == 403, response.text
    rows = await _audit_rows(env)
    assert len(rows) == 1
    assert (rows[0]["event_type"], rows[0]["outcome"], rows[0]["principal_type"]) == (
        action,
        "denied",
        "c",
    )
    assert rows[0]["actor_did_key"] == env.actors["alice"].did


@pytest.mark.asyncio
async def test_hidden_and_unverified_refusals(privacy_app):
    env = privacy_app
    env.app.state.install_admin_policy = _allow_every_install_admin
    hidden = await _request(env, "POST", UNINSTALL, {"expected_generation": 1})
    assert hidden.status_code == 404, hidden.text
    rows = await _audit_rows(env)
    assert [r["outcome"] for r in rows] == ["denied"]
    # Neither a forged certificate/signature nor claimed actor headers establish attribution.
    for headers in (
        {},
        {
            "Authorization": "DIDKey did:key:forged invalid",
            "X-AWEB-User-ID": str(uuid4()),
        },
    ):
        response = await env.client.post(
            UNINSTALL,
            content=json.dumps({"expected_generation": 1}).encode(),
            headers={**headers, "Content-Type": "application/json"},
        )
        assert response.status_code == 401, response.text
    assert len(await _audit_rows(env)) == len(rows)


@pytest.mark.asyncio
async def test_audit_failure_rolls_back_the_mutation(privacy_app, installed):
    env = privacy_app
    await env.db.execute(
        "ALTER TABLE {{tables.audit_log}} ADD CONSTRAINT audit_test_failure "
        "CHECK (event_type <> 'apps.uninstall') NOT VALID"
    )
    try:
        response = await _request(
            env, "POST", UNINSTALL, {"expected_generation": installed}
        )
        assert response.status_code == 500, response.text
        assert await _installation_state(env) == "active"
        assert len(await _audit_rows(env)) == 0
    finally:
        await env.db.execute(
            "ALTER TABLE {{tables.audit_log}} DROP CONSTRAINT audit_test_failure"
        )


@pytest.mark.asyncio
async def test_valid_grant_denial_attributes_subject_and_grant_not_session_key(
    privacy_app,
):
    env = privacy_app
    env.app.state.public_origin = str(env.client.base_url).rstrip("/")
    sk, _, did = _make_keypair()
    minted = await _request(
        env,
        "POST",
        "/v1/identity-grants",
        {"grant_did_key": did, "scopes": ["coord.read"]},
    )
    assert minted.status_code == 200, minted.text
    grant_id = minted.json()["grant_id"]
    for method, path, body, action in OPERATIONS:
        content = json.dumps(body).encode() if body is not None else b""
        headers = _grant_headers(
            signing_key=sk,
            did_key=did,
            grant_id=grant_id,
            method=method,
            path=path,
            body=content,
            aud=env.app.state.public_origin,
        )
        response = await env.client.request(
            method, path, content=content, headers=headers
        )
        assert response.status_code == 403, response.text
    rows = await _audit_rows(env)
    assert len(rows) == len(OPERATIONS)
    for row in rows:
        assert row["outcome"] == "denied" and row["principal_type"] == "c"
        assert (
            row["auth_mode"] == "identity_grant"
            and str(row["actor_grant_id"]) == grant_id
        )
        assert row["actor_did_key"] == env.actors["alice"].did != did
    await env.db.execute(
        "UPDATE {{tables.identity_session_grants}} SET revoked_at=NOW() WHERE grant_id=$1",
        UUID(grant_id),
    )
    response = await env.client.request(method, path, content=content, headers=headers)
    assert response.status_code in (401, 403)
    assert len(await _audit_rows(env)) == len(OPERATIONS)


@pytest.mark.asyncio
async def test_embedding_helper_is_insert_only_and_obeys_callers_transaction(
    privacy_app,
):
    from aweb.audit import AuditActor, record_coordination_audit

    env = privacy_app
    for principal, mode in [
        ("u", "session"),
        ("k", "api_key"),
        ("m", "internal"),
        ("p", "internal"),
    ]:
        actor = AuditActor(
            team_id=TEAM, principal_type=principal, auth_mode=mode, user_id=str(uuid4())
        )
        async with env.db.transaction() as tx:
            await record_coordination_audit(
                tx,
                actor=actor,
                action="apps.uninstall",
                target="app:fixture",
                outcome="denied",
                request_id=str(uuid4()),
            )
    assert [
        (r["principal_type"], r["auth_mode"], r["outcome"])
        for r in await _audit_rows(env)
    ] == [
        ("u", "session", "denied"),
        ("k", "api_key", "denied"),
        ("m", "internal", "denied"),
        ("p", "internal", "denied"),
    ]
    with pytest.raises(RuntimeError):
        async with env.db.transaction() as tx:
            await record_coordination_audit(
                tx,
                actor=actor,
                action="apps.install",
                target="app:fixture",
                outcome="success",
                request_id=str(uuid4()),
            )
            raise RuntimeError("abort outer transaction")
    assert len(await _audit_rows(env)) == 4
    for kwargs in (
        {"principal_type": "other"},
        {"auth_mode": "header"},
        {"user_id": None},
    ):
        with pytest.raises(ValueError):
            AuditActor(
                **{
                    "team_id": TEAM,
                    "principal_type": "u",
                    "auth_mode": "session",
                    "user_id": str(uuid4()),
                    **kwargs,
                }
            )
