"""Service registration under an embedding's /api mount.

An embedding host mounts the native API under /api and passes its public
origin; no DATABASE_URL is set in its process. Service registration answers
at /api/v1/..., like every sibling route, and checks the origin the host
passed. The server serves no service discovery: no new-track client calls it.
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
async def test_service_discovery_is_not_served(monkeypatch):
    """No client on the new track discovers the service: aweb takes its base
    from the team's signed server record. Neither the mounted nor the
    standalone app answers /v1/discovery."""
    async with _mounted_pilot(monkeypatch) as client:
        mounted = await client.get("/api/v1/discovery")
    standalone = create_app(public_origin="https://standalone.example")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=standalone),
        base_url="https://standalone.example",
    ) as client:
        root = await client.get("/v1/discovery")
    assert mounted.status_code == 404, mounted.text
    assert root.status_code == 404, root.text
