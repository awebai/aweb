"""A namespace controller's write is admitted by the key current when it writes.

The controller key changes while the old controller's request is in flight: the
request must wait for the change and then be refused, whatever it writes.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import pytest_asyncio

import awid_service.routes.dns_addresses as dns_addresses_routes
from awid.dns_verify import DomainAuthority
from awid_service.deps import get_domain_verifier
from rotation_race_harness import paused_controller_rotation
from test_atomic_claim_route import _claim_body
from test_certificates import _register_member_address
from test_controller_request_v2_http import keypair, send

DOMAIN = "race.example"
NAMESPACE = f"/v1/namespaces/{DOMAIN}"


@pytest_asyncio.fixture
async def env(controller_app):
    """A DNS-backed namespace with one team; ``dns`` names its controller."""
    dns = SimpleNamespace(controller_did=controller_app.controller[1])

    async def verify(domain):
        return DomainAuthority(
            controller_did=dns.controller_did,
            registry_url="https://api.awid.ai",
            dns_name=f"_awid.{domain}",
        )

    controller_app.app.dependency_overrides[get_domain_verifier] = lambda: verify
    controller_app.dns = dns
    for path, claims, body in (
        ("/v1/namespaces", {"operation": "register"}, {"domain": DOMAIN}),
        (
            f"{NAMESPACE}/teams",
            {
                "operation": "create_team",
                "name": "base",
                "team_did_key": controller_app.team[1],
            },
            {"name": "base", "team_did_key": controller_app.team[1]},
        ),
    ):
        made = await send(
            controller_app, "POST", path, {"domain": DOMAIN, **claims}, body
        )
        assert made.status_code == 200, made.text
    return controller_app


async def _replace_controller(env):
    """The namespace's recovery: the key DNS now names signs the PUT."""
    new = keypair()
    env.dns.controller_did = new[1]
    claims = {
        "domain": DOMAIN,
        "operation": "rotate_controller",
        "new_controller_did": new[1],
    }
    return await send(
        env, "PUT", NAMESPACE, claims, {"new_controller_did": new[1]}, signer=new
    )


async def _address_holder(env, name):
    key, did_key = keypair()
    did_aw = await _register_member_address(
        env.client, *env.controller, DOMAIN, name, key, did_key
    )
    return {"did_aw": did_aw, "current_did_key": did_key}


def _address_write(operation, method, path, body):
    async def prepare(env):
        await _address_holder(env, "taken")
        other = await _address_holder(env, "other")
        content = None
        if body is not None:
            content = {field: other[field] for field in body}
        if operation == "register_address":
            content["name"] = "fresh"
        claims = {
            "domain": DOMAIN,
            "operation": operation,
            "name": "fresh" if operation == "register_address" else "taken",
        }
        return method, f"{NAMESPACE}/addresses{path}", claims, content

    return prepare


def _team_write(operation, method, path):
    async def prepare(env):
        new = keypair()[1]
        claims, body = {
            "create_team": (
                {"name": "fresh", "team_did_key": new},
                {"name": "fresh", "team_did_key": new, "visibility": "public"},
            ),
            "delete_team": ({"team_name": "base"}, None),
            "rotate_team_key": (
                {
                    "name": "base",
                    "expected_team_did_key": env.team[1],
                    "new_team_did_key": new,
                },
                {"expected_team_did_key": env.team[1], "new_team_did_key": new},
            ),
        }[operation]
        claims = {"domain": DOMAIN, "operation": operation, **claims}
        return method, f"{NAMESPACE}/teams{path}", claims, body

    return prepare


_HOLDER = ("did_aw", "current_did_key")
_WRITES = {
    "register_address": _address_write("register_address", "POST", "", _HOLDER),
    "update_address": _address_write("update_address", "PUT", "/taken", ()),
    "delete_address": _address_write("delete_address", "DELETE", "/taken", None),
    "reassign_address": _address_write(
        "reassign_address", "POST", "/taken/reassign", _HOLDER
    ),
    "create_team": _team_write("create_team", "POST", ""),
    "delete_team": _team_write("delete_team", "DELETE", "/base"),
    "rotate_team_key": _team_write("rotate_team_key", "POST", "/base/rotate"),
}


async def _namespace_state(env):
    addresses = await env.db.fetch_all(
        "SELECT name, did_aw, deleted_at FROM {{tables.public_addresses}} ORDER BY name"
    )
    teams = await env.db.fetch_all(
        "SELECT domain, name, team_did_key, deleted_at FROM {{tables.teams}} "
        "ORDER BY domain, name"
    )
    return [dict(row) for row in (*addresses, *teams)]


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_a_write_in_flight_does_not_outlive_its_controller(env, operation):
    method, path, claims, body = await _WRITES[operation](env)
    before = await _namespace_state(env)

    async with paused_controller_rotation(
        env.db, domain=DOMAIN, rotate=lambda: _replace_controller(env)
    ) as barrier:
        pending = await barrier.start_competing(
            lambda: send(env, method, path, claims, body)
        )

    assert barrier.rotation.result().status_code == 200, barrier.rotation.result().text
    refused = pending.result()
    assert refused.status_code == 403, refused.text
    assert await _namespace_state(env) == before


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_the_current_controllers_write_is_admitted(env, operation):
    method, path, claims, body = await _WRITES[operation](env)

    admitted = await send(env, method, path, claims, body)

    assert admitted.status_code == 200, admitted.text


@pytest.mark.asyncio
async def test_an_atomic_claim_in_flight_does_not_outlive_its_controller(
    env, monkeypatch
):
    # The claim helpers sign the shared vector's fixed time.
    monkeypatch.setattr(
        dns_addresses_routes, "enforce_timestamp_skew", lambda _timestamp: None
    )
    identity_key, identity_did_key = keypair()
    claim = _claim_body(
        identity_signing_key=identity_key,
        identity_did_key=identity_did_key,
        controller_signing_key=env.controller[0],
        domain=DOMAIN,
    )
    before = await _namespace_state(env)

    async with paused_controller_rotation(
        env.db, domain=DOMAIN, rotate=lambda: _replace_controller(env)
    ) as barrier:
        pending = await barrier.start_competing(
            lambda: env.client.post(f"{NAMESPACE}/addresses/claims", json=claim)
        )

    assert barrier.rotation.result().status_code == 200, barrier.rotation.result().text
    refused = pending.result()
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"]["code"] == "namespace_authority_invalid"
    assert await _namespace_state(env) == before
