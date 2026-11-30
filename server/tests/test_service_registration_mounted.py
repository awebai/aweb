"""Service registration and discovery under an embedding's /api mount.

An embedding host mounts the native API under /api and passes its public
origin; no DATABASE_URL is set in its process. Discovery and service
registration answer at /api/v1/..., like every sibling route, and name the
origin the host passed.
"""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from starlette.applications import Starlette
from starlette.routing import Mount

from aweb.api import create_app

PILOT_ORIGIN = "https://pilot.example"


def _mounted_pilot(monkeypatch) -> httpx.AsyncClient:
    for name in (
        "DATABASE_URL",
        "AWEB_DATABASE_URL",
        "AWEB_DISCOVERY_ORIGIN",
        "AWEB_PUBLIC_ORIGIN",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWID_PUBLIC_REGISTRY_URL", "https://registry.example")
    api_app = create_app(public_origin=PILOT_ORIGIN)
    # The handler is reached before any database use; the route only needs a
    # handle to exist.
    api_app.state.db = object()
    host = Starlette(routes=[Mount("/api", app=api_app)])
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=host), base_url=PILOT_ORIGIN
    )


@pytest.mark.asyncio
async def test_discovery_answers_under_the_mount_with_the_embeddings_origin(
    monkeypatch,
):
    async with _mounted_pilot(monkeypatch) as client:
        response = await client.get("/api/v1/discovery")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["aweb_url"] == PILOT_ORIGIN
    assert body["onboarding_url"] == PILOT_ORIGIN
    assert (
        body["team_registration_url"] == f"{PILOT_ORIGIN}/api/v1/teams/service-register"
    )


@pytest.mark.asyncio
async def test_service_register_answers_under_the_mount_and_checks_the_embeddings_origin(
    monkeypatch,
):
    stale = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    request = {
        "awid_team_id": "crew:pilot.example",
        "service_url": PILOT_ORIGIN,
        "dry_run": True,
        "timestamp": stale,
        "controller_signature": "unused",
    }
    async with _mounted_pilot(monkeypatch) as client:
        response = await client.post("/api/v1/teams/service-register", json=request)
        mismatched = await client.post(
            "/api/v1/teams/service-register",
            json={**request, "service_url": "https://elsewhere.example"},
        )
    # The signed service URL is the embedding's origin, so the request passes
    # that check and stops at the expired timestamp.
    assert response.status_code == 422, response.text
    assert response.json()["detail"]["code"] == "invalid_controller_timestamp"
    assert mismatched.status_code == 422, mismatched.text
    assert mismatched.json()["detail"]["code"] == "service_url_mismatch"


@pytest.mark.asyncio
async def test_standalone_discovery_names_its_own_registration_path(monkeypatch):
    """At the standalone server's root, registration answers at /v1/..., and
    discovery names that path, not the mounted one."""
    for name in (
        "DATABASE_URL",
        "AWEB_DATABASE_URL",
        "AWEB_DISCOVERY_ORIGIN",
        "AWEB_PUBLIC_ORIGIN",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWID_PUBLIC_REGISTRY_URL", "https://registry.example")
    app = create_app(public_origin="https://standalone.example")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://standalone.example"
    ) as client:
        response = await client.get("/v1/discovery")
    assert response.status_code == 200, response.text
    assert (
        response.json()["team_registration_url"]
        == "https://standalone.example/v1/teams/service-register"
    )
