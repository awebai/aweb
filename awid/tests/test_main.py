from __future__ import annotations

import base64
import itertools
import logging
import os
import sys
import traceback
from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient

import awid.ratelimit as ratelimit_module
from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.e2ee_keys import build_encryption_key_assertion
from awid.log import identity_state_hash
from awid.ratelimit import MemoryFixedWindowRateLimiter, normalize_service_token
from awid.signing import canonical_json_bytes, sign_message
from awid_service.deps import get_domain_verifier
from awid_service.main import create_app
from conftest import controller_auth


def test_service_token_requires_at_least_32_bytes():
    assert normalize_service_token(None) is None
    assert normalize_service_token(" " * 40) is None
    with pytest.raises(ValueError, match="at least 32 bytes"):
        normalize_service_token("too-short")


def test_create_app_requires_complete_library_dependencies(awid_db_infra, fake_redis):
    with pytest.raises(ValueError):
        create_app(db_infra=awid_db_infra)

    with pytest.raises(ValueError):
        create_app(redis=fake_redis)


def test_get_manager_accepts_any_name(awid_db_infra):
    assert awid_db_infra.get_manager("aweb") is awid_db_infra.get_manager("server")
    assert awid_db_infra.get_manager("anything") is awid_db_infra.get_manager("aweb")


@pytest.mark.asyncio
async def test_health_and_ops_health_expose_registry_state(client, fake_redis):
    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert (
        health.json()["checks"]["redis"] == health.json()["checks"]["database"] == "ok"
    )
    assert health.json()["checks"]["schema"] == "awid"

    ops = await client.get("/ops/health")
    assert ops.status_code == 200
    assert ops.json() == health.json()

    ready = await client.get("/ready")
    assert ready.status_code == 200
    assert ready.json() == health.json()

    live = await client.get("/live")
    assert (live.status_code, live.json()) == (200, {"status": "ok"})

    # The probes are unauthenticated and count against no rate limit.
    assert fake_redis.eval_calls == []


class BrokenRedis:
    async def ping(self) -> bool:
        raise RuntimeError("redis failure at redis://secret-host:6379/0")


class BrokenDbManager:
    async def fetch_value(self, _query: str):
        raise RuntimeError("postgres failure at postgresql://secret-host/db")


class BrokenDbInfra:
    is_initialized = True
    schema = "awid"

    def get_manager(self, _name: str = "aweb"):
        return BrokenDbManager()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "redis_fails,database_fails",
    [(False, True), (True, False), (True, True)],
    ids=["database-fails", "redis-fails", "both-fail"],
)
async def test_health_answers_503_and_hides_backend_exception_details(
    awid_db_infra, fake_redis, redis_fails, database_fails
):
    app = create_app(
        db_infra=BrokenDbInfra() if database_fails else awid_db_infra,
        redis=BrokenRedis() if redis_fails else fake_redis,
    )
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as test_client:
            response = await test_client.get("/health")
            ops = await test_client.get("/ops/health")
            ready = await test_client.get("/ready")
            live = await test_client.get("/live")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "unhealthy"
    assert "capabilities" not in payload
    assert payload["checks"]["redis"] == ("error" if redis_fails else "ok")
    assert payload["checks"]["database"] == ("error" if database_fails else "ok")
    assert "secret-host" not in response.text
    assert (ops.status_code, ops.json()) == (503, payload)
    assert (ready.status_code, ready.json()) == (503, payload)
    assert (live.status_code, live.json()) == (200, {"status": "ok"})


@pytest.mark.asyncio
async def test_openapi_only_mounts_registry_routes(client):
    resp = await client.get("/openapi.json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    assert "/v1/did/{did_aw}/key" in paths
    assert "/v1/namespaces/{domain}" in paths
    assert "/v1/namespaces/{domain}/addresses/{name}" in paths
    assert "/v1/status" not in paths


@pytest.mark.asyncio
async def test_trusted_service_token_uses_constant_time_comparison_for_reads_and_provisioning(
    awid_db_infra, fake_redis, fake_domain_verifier, monkeypatch
):
    token = "trusted-service-token-with-at-least-32-bytes"
    monkeypatch.setenv("AWID_SERVICE_TOKEN", token)
    compared: list[tuple[bytes, bytes]] = []

    def constant_time_compare(expected: bytes, presented: bytes) -> bool:
        compared.append((expected, presented))
        return expected == presented

    monkeypatch.setattr(
        ratelimit_module.secrets, "compare_digest", constant_time_compare
    )
    app = create_app(db_infra=awid_db_infra, redis=fake_redis)
    app.dependency_overrides[get_domain_verifier] = lambda: fake_domain_verifier

    _, public_key = generate_keypair()
    missing_did_aw = stable_id_from_did_key(did_from_public_key(public_key))
    headers = {"X-AWID-Service-Token": token}

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as test_client:
            key_response = await test_client.get(
                f"/v1/did/{missing_did_aw}/key", headers=headers
            )
            addresses_response = await test_client.get(
                f"/v1/did/{missing_did_aw}/addresses", headers=headers
            )
            namespace_response = await test_client.get(
                "/v1/namespaces", headers=headers
            )
            write_response = await test_client.post("/v1/did", json={}, headers=headers)

    assert key_response.status_code == 404
    assert addresses_response.status_code == 200
    assert namespace_response.status_code == 200
    assert write_response.status_code == 422
    assert fake_redis.eval_calls == []
    assert compared == [(token.encode(), token.encode())] * 4


@pytest.mark.asyncio
async def test_wrong_trusted_service_token_falls_back_and_emits_metric_signal(
    awid_db_infra, fake_redis, fake_domain_verifier, monkeypatch, capsys
):
    monkeypatch.setenv(
        "AWID_SERVICE_TOKEN", "trusted-service-token-with-at-least-32-bytes"
    )
    app = create_app(db_infra=awid_db_infra, redis=fake_redis)
    app.dependency_overrides[get_domain_verifier] = lambda: fake_domain_verifier

    _, public_key = generate_keypair()
    missing_did_aw = stable_id_from_did_key(did_from_public_key(public_key))

    # The embedding host, rather than the library, selects its output sink.
    rate_logger = logging.getLogger("awid.ratelimit")
    handler = logging.StreamHandler(sys.stdout)
    rate_logger.addHandler(handler)
    try:
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as test_client:
                response = await test_client.get(
                    f"/v1/did/{missing_did_aw}/key",
                    headers={
                        "X-AWID-Service-Token": "wrong-service-token-with-at-least-32-bytes"
                    },
                )
    finally:
        rate_logger.removeHandler(handler)
        handler.close()

    assert response.status_code == 404
    assert len(fake_redis.eval_calls) == 1
    assert "event=awid_service_credential_rejected" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_standalone_registry_configures_stdout_and_logs_rejected_service_token(
    test_db_factory, monkeypatch, capsys
):
    db = await test_db_factory.create_db(suffix="standalone_stdout")
    monkeypatch.setenv("AWID_DATABASE_URL", db.config.get_dsn())
    monkeypatch.setenv(
        "AWID_REDIS_URL", os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")
    )
    monkeypatch.setenv("AWID_LOG_LEVEL", "info")
    monkeypatch.setenv("AWID_LOG_JSON", "false")
    monkeypatch.setenv(
        "AWID_SERVICE_TOKEN", "trusted-service-token-with-at-least-32-bytes"
    )
    app = create_app()  # No injected dependencies: enter the real standalone lifespan.
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    try:
        async with app.router.lifespan_context(app):
            assert root.level == logging.INFO
            transport = ASGITransport(app=app, client=("192.0.2.91", 12345))
            async with AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                assert (await client.get("/health")).status_code == 200
                _, public_key = generate_keypair()
                did = stable_id_from_did_key(did_from_public_key(public_key))
                response = await client.get(
                    f"/v1/did/{did}/key",
                    headers={
                        "X-AWID-Service-Token": "wrong-service-token-with-at-least-32-bytes"
                    },
                )
                assert response.status_code == 404
    finally:
        # Restore the test process only AFTER observing real standalone startup;
        # no handler is installed by the test to satisfy its stdout assertions.
        standalone_handlers = [
            handler for handler in root.handlers if handler not in handlers
        ]
        root.handlers[:] = handlers
        root.setLevel(level)
        for handler in standalone_handlers:
            handler.close()
    output = capsys.readouterr().out
    assert "Starting awid registry service (standalone mode)" in output
    assert "event=awid_service_credential_rejected" in output
    assert "trusted-service-token-with-at-least-32-bytes" not in output
    assert "wrong-service-token-with-at-least-32-bytes" not in output


@pytest.mark.asyncio
async def test_awid_rate_limit_disabled_uses_noop_limiter(
    awid_db_infra, fake_redis, fake_domain_verifier, monkeypatch
):
    monkeypatch.setenv("AWID_RATE_LIMIT_DISABLED", "1")
    app = create_app(db_infra=awid_db_infra, redis=fake_redis)
    app.dependency_overrides[get_domain_verifier] = lambda: fake_domain_verifier

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as test_client:
            health = await test_client.get("/health")
            namespace = await test_client.get("/v1/namespaces")
            address = await test_client.get(
                "/v1/namespaces/example.com/addresses/alice"
            )

    assert health.status_code == 200
    assert health.json()["checks"]["rate_limiter"] == "NoOpRateLimiter"
    assert namespace.status_code == 200
    assert address.status_code == 404
    assert fake_redis.eval_calls == []


@pytest.mark.asyncio
async def test_namespace_mutation_routes_use_overridden_domain_verifier(
    client, controller_identity
):
    signing_key, _ = controller_identity

    response = await client.post(
        "/v1/namespaces",
        json={"domain": "example.com"},
        auth=controller_auth(signing_key, domain="example.com", operation="register"),
    )

    assert response.status_code == 200, response.text
    assert response.json()["domain"] == "example.com"


@pytest.mark.asyncio
async def test_trusted_service_token_bypasses_revocation_list_limit(
    awid_db_infra, fake_redis, fake_domain_verifier, monkeypatch
):
    """aweb-abfp: aweb backends poll revocations per team per 60s as the input
    to membership enforcement, and a 429 here becomes a fail-closed 503 on the
    requests they serve. A trusted service token bypasses the per-IP bucket;
    anonymous callers keep it."""
    token = "trusted-service-token-with-at-least-32-bytes"
    monkeypatch.setenv("AWID_SERVICE_TOKEN", token)
    app = create_app(db_infra=awid_db_infra, redis=fake_redis)
    app.dependency_overrides[get_domain_verifier] = lambda: fake_domain_verifier
    headers = {"X-AWID-Service-Token": token}

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as test_client:
            fake_redis.eval_calls.clear()
            with_token = await test_client.get(
                "/v1/namespaces/acme.com/teams/ops/revocations", headers=headers
            )
            assert with_token.status_code == 404  # team absent; the route ran
            assert fake_redis.eval_calls == []

            anonymous = await test_client.get(
                "/v1/namespaces/acme.com/teams/ops/revocations"
            )
            assert anonymous.status_code == 404
            rate_keys = [call[0][2] for call in fake_redis.eval_calls]
            assert any(":revocation_list:" in key for key in rate_keys)


# All rate-limited registry reads, including those which still require a path
# signature after a service credential has exempted the per-IP rate limit.
_READ_LIMIT_ROUTES = [
    ("did_key", "/v1/did/{did}/key", 404),
    ("did_addresses", "/v1/did/{did}/addresses", 200),
    ("did_head", "/v1/did/{did}/head", 404),
    ("did_full", "/v1/did/{did}/full", 401),
    ("did_log", "/v1/did/{did}/log", 200),
    ("namespace_get", "/v1/namespaces/example.com", 404),
    ("namespace_list", "/v1/namespaces", 200),
    ("address_get", "/v1/namespaces/example.com/addresses/alice", 404),
    ("address_list", "/v1/namespaces/example.com/addresses", 404),
    ("a2a_publication_get", "/v1/namespaces/example.com/addresses/alice/a2a", 404),
    ("team_list", "/v1/namespaces/example.com/teams", 200),
    ("team_get", "/v1/namespaces/example.com/teams/ops", 404),
    ("certificate_list", "/v1/namespaces/example.com/teams/ops/certificates", 404),
    ("team_member_get", "/v1/namespaces/example.com/teams/ops/members/alice", 404),
    (
        "certificate_fetch",
        "/v1/namespaces/example.com/teams/ops/certificates/missing",
        401,
    ),
    (
        "certificate_status",
        "/v1/namespaces/example.com/teams/ops/certificates/missing/status",
        404,
    ),
    ("revocation_list", "/v1/namespaces/example.com/teams/ops/revocations", 404),
]

_SERVICE_WRITE_LIMIT_ROUTES = [
    ("did_update", "PUT", "/v1/did/{did}"),
    ("namespace_reverify", "POST", "/v1/namespaces/example.com/reverify"),
    ("namespace_rotate", "POST", "/v1/namespaces/example.com/rotate"),
    ("namespace_delete", "DELETE", "/v1/namespaces/example.com"),
    ("address_atomic_claim", "POST", "/v1/namespaces/example.com/addresses/claims"),
    ("team_rotate", "POST", "/v1/namespaces/example.com/teams/ops/rotate"),
    ("namespace_update", "PATCH", "/v1/namespaces/example.com"),
    ("namespace_rotate", "PUT", "/v1/namespaces/example.com"),
    ("address_update", "PUT", "/v1/namespaces/example.com/addresses/alice"),
    ("address_delete", "DELETE", "/v1/namespaces/example.com/addresses/alice"),
    ("address_reassign", "POST", "/v1/namespaces/example.com/addresses/alice/reassign"),
    ("a2a_delegation_publish", "POST", "/v1/a2a/delegations"),
    ("a2a_publication_publish", "POST", "/v1/a2a/publications"),
]


def _missing_did_path(path):
    _, public_key = generate_keypair()
    return path.format(did=stable_id_from_did_key(did_from_public_key(public_key)))


def _assert_limited(response):
    assert response.status_code == 429, response.text
    assert response.json()["detail"] == "rate limit exceeded"
    assert response.headers["X-RateLimit-Remaining"] == "0"
    assert "Retry-After" in response.headers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bucket,path,status", _READ_LIMIT_ROUTES, ids=[r[0] for r in _READ_LIMIT_ROUTES]
)
async def test_every_read_bucket_trusted_exemption(
    client, fake_redis, monkeypatch, caplog, bucket, path, status
):
    caplog.set_level(logging.INFO, logger="awid.ratelimit")
    token = "trusted-service-token-with-at-least-32-bytes"
    wrong = "wrong-service-token-with-at-least-32-bytes"
    app = client._transport.app
    monkeypatch.setattr(app.state, "awid_service_token", token)
    # Short budget, long fixed window: test exhaustion without hundreds of
    # requests or minute-boundary flakes. The actual Redis limiter still runs.
    monkeypatch.setitem(ratelimit_module._BUCKET_DEFAULTS, bucket, (2, 2**31))
    path = _missing_did_path(path)
    for remaining in (1, 0):
        response = await client.get(path)
        assert response.status_code == status, response.text
        # HTTPExceptions replace response headers, so the limiter's Redis
        # calls below establish that those endpoints consumed the budget too.
        if status == 200:
            assert response.headers["X-RateLimit-Remaining"] == str(remaining)
    _assert_limited(await client.get(path))
    assert len(fake_redis.eval_calls) == 3
    assert all(f":{bucket}:" in call[0][2] for call in fake_redis.eval_calls)

    response = await client.get(path, headers={"X-AWID-Service-Token": token})
    assert response.status_code == status, response.text
    assert "X-RateLimit-Limit" not in response.headers
    assert len(fake_redis.eval_calls) == 3  # exemption never hits the limiter
    assert f"value=1 bucket={bucket}" in caplog.text
    caplog.clear()

    _assert_limited(await client.get(path))
    assert "awid_service_credential_rejected" not in caplog.text
    _assert_limited(await client.get(path, headers={"X-AWID-Service-Token": wrong}))
    rejected = caplog.text
    assert (
        f"event=awid_service_credential_rejected metric=awid_service_credential_rejected value=1 bucket={bucket}"
        in rejected
    )
    assert token not in rejected and wrong not in rejected
    caplog.clear()

    # Even an otherwise valid token cannot exempt an unconfigured deployment.
    monkeypatch.setattr(app.state, "awid_service_token", None)
    _assert_limited(await client.get(path, headers={"X-AWID-Service-Token": token}))
    rejected = caplog.text
    assert "event=awid_service_credential_rejected" in rejected
    assert "event=awid_service_exempt" not in rejected
    assert token not in rejected
    assert len(fake_redis.eval_calls) == 6


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bucket,method,path",
    _SERVICE_WRITE_LIMIT_ROUTES,
    ids=[r[0] for r in _SERVICE_WRITE_LIMIT_ROUTES],
)
async def test_cloud_write_ip_exemption_keeps_route_validation(
    client, fake_redis, monkeypatch, caplog, bucket, method, path
):
    token = "trusted-service-token-with-at-least-32-bytes"
    wrong = "wrong-service-token-with-at-least-32-bytes"
    app = client._transport.app
    monkeypatch.setattr(app.state, "awid_service_token", token)
    monkeypatch.setitem(ratelimit_module._BUCKET_DEFAULTS, bucket, (60, 2**31))
    path = _missing_did_path(path)
    # A credential only exempts the IP bucket, never the handler's proofs or body.
    responses = [await client.request(method, path, json={}) for _ in range(60)]
    expected = responses[0]
    assert expected.status_code in (400, 401, 404, 422), expected.text
    assert all(
        r.status_code == expected.status_code and r.json() == expected.json()
        for r in responses
    )
    _assert_limited(await client.request(method, path, json={}))
    assert len(fake_redis.eval_calls) == 61
    for _ in range(61):
        response = await client.request(
            method, path, json={}, headers={"X-AWID-Service-Token": token}
        )
        assert response.status_code == expected.status_code, response.text
        assert response.json() == expected.json()
    assert len(fake_redis.eval_calls) == 61
    _assert_limited(await client.request(method, path, json={}))
    _assert_limited(
        await client.request(
            method, path, json={}, headers={"X-AWID-Service-Token": wrong}
        )
    )
    monkeypatch.setattr(app.state, "awid_service_token", None)
    _assert_limited(
        await client.request(
            method, path, json={}, headers={"X-AWID-Service-Token": token}
        )
    )
    assert token not in caplog.text and wrong not in caplog.text


def _new_registration():
    signing_key, public_key = generate_keypair()
    did_key = did_from_public_key(public_key)
    did_aw = stable_id_from_did_key(did_key)
    body = {
        "did_aw": did_aw,
        "seq": 1,
        "operation": "register_did",
        "previous_did_key": None,
        "new_did_key": did_key,
        "prev_entry_hash": None,
        "state_hash": identity_state_hash(did_aw=did_aw, current_did_key=did_key),
        "authorized_by": did_key,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    body["proof"] = sign_message(signing_key, canonical_json_bytes(body))
    return signing_key, body


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operation", ["did_register", "namespace_register", "self", "hosted_custodial"]
)
@pytest.mark.parametrize("credential", ["valid", "missing", "wrong", "unconfigured"])
async def test_service_provisioning_keeps_public_hourly_limits(
    client, controller_identity, monkeypatch, operation, credential
):
    # Exercise real routes, database writes, signatures and the fixed-window
    # limiter at the published 10/h and 30/h boundaries: a new identity's or
    # namespace's by its client IP, a registered identity's new key by its signer.
    token = "trusted-service-token-with-at-least-32-bytes"
    app = client._transport.app
    monkeypatch.setattr(
        app.state, "awid_service_token", None if credential == "unconfigured" else token
    )
    monkeypatch.setattr(app.state, "rate_limiter", MemoryFixedWindowRateLimiter())
    monkeypatch.setattr(ratelimit_module.time, "time", lambda: 1800000000.0)
    headers = (
        {}
        if credential == "missing"
        else {
            "X-AWID-Service-Token": "wrong-service-token-with-at-least-32-bytes"
            if credential == "wrong"
            else token
        }
    )
    limit = 10 if operation in ("did_register", "namespace_register") else 30

    if limit == 30:
        signing_key, registration = _new_registration()
        registered = await client.post("/v1/did", json=registration)
        assert registered.status_code == 200, registered.text
        path = f"/v1/did/{registration['did_aw']}/encryption-key"

    new_keys = itertools.count(1)

    def new_key_assertion():
        return build_encryption_key_assertion(
            signing_key=signing_key,
            identity_did=registration["new_did_key"],
            identity_stable_id=registration["did_aw"],
            encryption_public_key=bytes([next(new_keys)]) * 32,
            custody=operation,
        )

    for attempt in range(limit + 1):
        request_headers = dict(headers)
        auth = None
        if operation == "did_register":
            _, body = _new_registration()
            path = "/v1/did"
        elif operation == "namespace_register":
            body = {"domain": f"customer-{attempt}.example.com"}
            auth = controller_auth(
                controller_identity[0], domain=body["domain"], operation="register"
            )
            path = "/v1/namespaces"
        else:
            body = new_key_assertion()
        response = await client.post(
            path, json=body, headers=request_headers, auth=auth
        )
        if credential == "valid" or attempt < limit:
            assert response.status_code == 200, response.text
            if credential == "valid" and attempt == limit:
                assert "X-RateLimit-Limit" not in response.headers
            elif credential != "valid":
                assert response.headers["X-RateLimit-Limit"] == str(limit)
                assert response.headers["X-RateLimit-Remaining"] == str(
                    limit - attempt - 1
                )
        else:
            _assert_limited(response)
            assert response.headers["X-RateLimit-Limit"] == str(limit)
            assert int(response.headers["Retry-After"]) == 3600

    # The trusted request still works after the public bucket is full;
    # missing/wrong tokens still fail after trusted traffic has succeeded.
    async def post_again(headers):
        # A key already stored is its sender's to count, not its signer's.
        again = new_key_assertion() if limit == 30 else body
        return await client.post(path, json=again, headers=headers, auth=auth)

    monkeypatch.setattr(app.state, "awid_service_token", token)
    if credential == "valid":
        public_headers = dict(request_headers)
        public_headers.pop("X-AWID-Service-Token", None)
        for _ in range(limit):
            response = await post_again(public_headers)
            assert response.status_code == 200, response.text
    trusted_headers = {**request_headers, "X-AWID-Service-Token": token}
    response = await post_again(trusted_headers)
    assert response.status_code == 200, response.text
    for presented in (None, "wrong-service-token-with-at-least-32-bytes"):
        limited_headers = dict(request_headers)
        limited_headers.pop("X-AWID-Service-Token", None)
        if presented:
            limited_headers["X-AWID-Service-Token"] = presented
        _assert_limited(await post_again(limited_headers))


@pytest.mark.asyncio
async def test_service_provisioning_token_does_not_authorize_writes(
    client, monkeypatch
):
    token = "trusted-service-token-with-at-least-32-bytes"
    monkeypatch.setattr(client._transport.app.state, "awid_service_token", token)
    headers = {"X-AWID-Service-Token": token}
    _, registration = _new_registration()
    invalid = {**registration, "proof": "A" * 86}
    response = await client.post("/v1/did", json=invalid, headers=headers)
    assert response.status_code == 401
    assert response.json()["detail"] == "invalid proof"
    response = await client.post(
        "/v1/namespaces", json={"domain": "example.com"}, headers=headers
    )
    assert response.status_code == 401

    signing_key, registration = _new_registration()
    response = await client.post("/v1/did", json=registration, headers=headers)
    assert response.status_code == 200, response.text
    for custody in ("self", "hosted_custodial"):
        body = build_encryption_key_assertion(
            signing_key=signing_key,
            identity_did=registration["new_did_key"],
            identity_stable_id=registration["did_aw"],
            encryption_public_key=b"\x01" * 32,
            custody=custody,
        )
        body["signature"] = "invalid"
        response = await client.post(
            f"/v1/did/{registration['did_aw']}/encryption-key",
            json=body,
            headers=headers,
        )
        assert response.status_code == 422
        assert "invalid signature" in response.json()["detail"]


@pytest.mark.asyncio
async def test_service_exemption_telemetry_is_aggregated_per_bucket(
    client, fake_redis, monkeypatch, caplog
):
    caplog.set_level(logging.INFO, logger="awid.ratelimit")
    token = "trusted-service-token-with-at-least-32-bytes"
    monkeypatch.setattr(client._transport.app.state, "awid_service_token", token)
    path = _missing_did_path("/v1/did/{did}")
    caplog.clear()
    for bucket, suffix, count, status in (
        ("did_key", "key", 9, 404),
        ("did_addresses", "addresses", 3, 200),
    ):
        for n in range(1, count + 1):
            response = await client.get(
                f"{path}/{suffix}", headers={"X-AWID-Service-Token": token}
            )
            assert response.status_code == status
            events = [
                record.getMessage()
                for record in caplog.records
                if record.name == "awid.ratelimit"
            ]
            caplog.clear()
            expected = (
                [
                    f"event=awid_service_exempt metric=awid_service_exempt value={n} bucket={bucket}"
                ]
                if n in (1, 2, 4, 8)
                else []
            )
            assert events == expected
            assert all(
                token not in event and "testserver" not in event and path not in event
                for event in events
            )
    assert fake_redis.eval_calls == []


@pytest.mark.parametrize(
    "origins, message",
    [
        (None, "AWID_PUBLIC_ORIGINS is not set.*https://registry.example.com"),
        (" , ", "AWID_PUBLIC_ORIGINS is not set"),
        (
            "https://registry.example.com,https://registry.example.com/path",
            "Entry 2 of AWID_PUBLIC_ORIGINS is not an origin",
        ),
        ("registry.example.com", "Entry 1 of AWID_PUBLIC_ORIGINS is not an origin"),
    ],
    ids=["unset", "blank", "with-a-path", "without-a-scheme"],
)
@pytest.mark.parametrize("mode", ["standalone", "library"])
@pytest.mark.asyncio
async def test_a_registry_that_knows_no_public_origin_does_not_start(
    awid_db_infra, fake_redis, monkeypatch, mode, origins, message
):
    if origins is None:
        monkeypatch.delenv("AWID_PUBLIC_ORIGINS")
    else:
        monkeypatch.setenv("AWID_PUBLIC_ORIGINS", origins)

    with pytest.raises(RuntimeError, match=message):
        app = (
            create_app()
            if mode == "standalone"
            else create_app(db_infra=awid_db_infra, redis=fake_redis)
        )
        async with app.router.lifespan_context(app):
            pass


@pytest.mark.parametrize(
    "origins",
    [
        "https://a.example.com,https://b.example.com",
        "http://registry.example.com",
        "https://Registry.example.com",
        "https://registry.example.com:443",
    ],
    ids=["two", "not-https", "uppercase", "default-port"],
)
def test_a_registry_with_a_signing_key_takes_one_https_origin(
    monkeypatch, tmp_path, origins
):
    key_file = tmp_path / "standing.pem"
    seed = base64.b64encode(bytes(range(32))).decode()
    key_file.write_text(
        "-----BEGIN ED25519 PRIVATE KEY-----\n"
        f"{seed}\n"
        "-----END ED25519 PRIVATE KEY-----\n"
    )
    monkeypatch.setenv("AWID_STANDING_SIGNING_KEY_FILE", str(key_file))
    for issuer in ("https://registry.example.com", "https://registry.example.com:8443"):
        monkeypatch.setenv("AWID_PUBLIC_ORIGINS", issuer)
        assert create_app().state.standing_signer.issuer == issuer

    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", origins)
    with pytest.raises(ValueError, match="exactly one origin in AWID_PUBLIC_ORIGINS"):
        create_app()


@pytest.mark.parametrize(
    "origin",
    [
        "https://operator:hunter2@registry.example.com",
        "https://operator:hunter2",
        "https://registry.example.com/?token=hunter2",
    ],
    ids=["userinfo", "read-as-a-port", "query"],
)
@pytest.mark.parametrize("signing", [False, True], ids=["no-key", "with-a-key"])
@pytest.mark.asyncio
async def test_a_secret_in_a_public_origin_is_not_printed(
    monkeypatch, caplog, tmp_path, origin, signing
):
    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", origin)
    if signing:
        monkeypatch.setenv("AWID_STANDING_SIGNING_KEY_FILE", str(tmp_path / "key.pem"))

    with pytest.raises(RuntimeError, match="Entry 1 of AWID_PUBLIC_ORIGINS") as refused:
        app = create_app()
        async with app.router.lifespan_context(app):
            pass

    printed = "".join(traceback.format_exception(refused.value)) + caplog.text
    assert "hunter2" not in printed
