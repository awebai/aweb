from __future__ import annotations

import asyncio
import json
import os
import socket
from contextlib import asynccontextmanager

import httpx
import pytest
import uvicorn
from redis.asyncio import Redis

from awid.did import did_from_public_key, generate_keypair
from awid_service.main import create_app
from conftest import controller_request_headers
from test_registry_audience_dns import registry_audience_dns  # noqa: F401

_SETTING = "AWID_SERVED_NAMESPACES"
_SERVED = "awebai.org"
_OTHER = "other.example"
_PATH = "/v1/namespaces"


@asynccontextmanager
async def _registry(infra, monkeypatch, namespaces):
    if namespaces is None:
        monkeypatch.delenv(_SETTING, raising=False)
    else:
        monkeypatch.setenv(_SETTING, namespaces)
    monkeypatch.delenv("AWID_SKIP_DNS_VERIFY", raising=False)
    async with Redis.from_url(os.environ["REDIS_URL"], decode_responses=True) as redis:
        # The protocol by name: only then does asyncio set TCP_NODELAY on the
        # connections it accepts, so no answer waits 40 ms for a delayed ACK.
        with socket.socket(proto=socket.IPPROTO_TCP) as listener:
            listener.bind(("127.0.0.1", 0))
            origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
            monkeypatch.setenv("AWID_PUBLIC_ORIGINS", origin)
            server = uvicorn.Server(
                uvicorn.Config(
                    create_app(db_infra=infra, redis=redis),
                    lifespan="on",
                    ws="none",
                    log_level="warning",
                )
            )
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if task.done():
                            await task
                            raise AssertionError("AWID exited during startup")
                        await asyncio.sleep(0.01)
                async with httpx.AsyncClient(
                    base_url=origin, trust_env=False
                ) as client:
                    yield client
            finally:
                server.should_exit = True
                await asyncio.wait_for(task, timeout=10)


async def _write(client, method, path, operation, domain, controller, body):
    key, did = controller
    content = json.dumps(body, separators=(",", ":")).encode()
    headers = controller_request_headers(
        key,
        did,
        {"operation": operation, "domain": domain},
        method,
        path,
        content,
        overrides={"aud": str(client.base_url).rstrip("/")},
    )
    return await client.request(
        method,
        path,
        content=content,
        headers={**headers, "Content-Type": "application/json"},
    )


async def _register(client, domain, controller, *, wire_domain=None):
    return await _write(
        client,
        "POST",
        _PATH,
        "register",
        domain,
        controller,
        {"domain": wire_domain or domain},
    )


@pytest.mark.asyncio
async def test_scoped_registry_checks_canonical_namespace_before_authority(
    awid_db_infra,
    monkeypatch,
    controller_identity,
    registry_audience_dns,  # noqa: F811
):
    dns = registry_audience_dns
    dns.controller_did_key = controller_identity[1]

    async with _registry(awid_db_infra, monkeypatch, _SERVED) as client:
        assert (await client.get("/ready")).status_code == 200
        signed_outside = await _register(client, _OTHER, controller_identity)
        unsigned_outside = await client.post(_PATH, json={"domain": _OTHER})
        db = awid_db_infra.get_manager("aweb")
        assert (
            await db.fetch_value("SELECT count(*) FROM {{tables.dns_namespaces}}") == 0
        )
        assert signed_outside.status_code == unsigned_outside.status_code == 403
        assert signed_outside.json() == unsigned_outside.json()
        assert (
            signed_outside.json()["detail"] == "Namespace is outside the registry scope"
        )
        assert dns.queries == []

        unsigned_inside = await client.post(_PATH, json={"domain": _SERVED})
        assert unsigned_inside.status_code == 401
        assert dns.queries == []
        wrong_key, wrong_public = generate_keypair()
        wrong_controller = await _register(
            client, _SERVED, (wrong_key, did_from_public_key(wrong_public))
        )
        assert wrong_controller.status_code == 403
        assert (
            wrong_controller.json()["detail"]
            == "Signing key does not match DNS controller"
        )
        assert (
            await db.fetch_value("SELECT count(*) FROM {{tables.dns_namespaces}}") == 0
        )

        inside = await _register(
            client, _SERVED, controller_identity, wire_domain="AWEBai.ORG."
        )
        assert inside.status_code == 200, inside.text
        assert inside.json()["domain"] == _SERVED
        assert [name for name, _ in dns.queries] == ["_awid.awebai.org."] * 2
        assert (await client.get("/ready")).status_code == 200


@pytest.mark.asyncio
async def test_legacy_out_of_scope_row_refuses_readiness_until_retired(
    awid_db_infra,
    monkeypatch,
    controller_identity,
    registry_audience_dns,  # noqa: F811
):
    dns = registry_audience_dns
    dns.controller_did_key = controller_identity[1]
    async with _registry(awid_db_infra, monkeypatch, None) as client:
        existing = await _register(client, _OTHER, controller_identity)
        assert existing.status_code == 200, existing.text
        assert (await client.get("/ready")).status_code == 200

    async with _registry(awid_db_infra, monkeypatch, _SERVED) as client:
        assert (await client.get("/live")).status_code == 200
        readiness = await client.get("/ready")
        assert readiness.status_code == 503
        assert readiness.json()["checks"]["namespace_scope"] == "error"
        retired = await _write(
            client,
            "DELETE",
            f"{_PATH}/{_OTHER}",
            "delete_namespace",
            _OTHER,
            controller_identity,
            {},
        )
        assert retired.status_code == 200, retired.text
        readiness = await client.get("/ready")
        assert readiness.status_code == 200
        assert readiness.json()["checks"]["namespace_scope"] == "ok"


@pytest.mark.parametrize("setting", ["", "awebai.org,", "https://awebai.org"])
def test_invalid_config_cannot_start_an_unrestricted_registry(monkeypatch, setting):
    monkeypatch.setenv(_SETTING, setting)
    with pytest.raises(ValueError, match=_SETTING):
        create_app()
