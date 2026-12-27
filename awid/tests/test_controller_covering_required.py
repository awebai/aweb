"""A controller request is taken only in the covering form.

A signature that leaves the method, path and body out can be replayed with
another body: on an address reassign, one naming another identity.
"""

from __future__ import annotations

import json

import pytest

import test_controller_authority_race as race
from test_controller_authority_race import DOMAIN, NAMESPACE
from conftest import controller_request_headers
from test_controller_request_v2_http import send

env = race.env


async def _register_namespace(_env):
    return (
        "POST",
        "/v1/namespaces",
        {"domain": "other.example", "operation": "register"},
        {"domain": "other.example"},
    )


async def _update_namespace(_env):
    origin = {"default_delivery_origin": "https://mail.race.example"}
    claims = {"domain": DOMAIN, "operation": "update_namespace", **origin}
    return "PATCH", NAMESPACE, claims, origin


async def _delete_namespace(_env):
    return (
        "DELETE",
        NAMESPACE,
        {"domain": DOMAIN, "operation": "delete_namespace"},
        None,
    )


async def _replace_controller(env):
    new = {"new_controller_did": env.controller[1]}
    return (
        "PUT",
        NAMESPACE,
        {"domain": DOMAIN, "operation": "rotate_controller"} | new,
        new,
    )


_WRITES = race._WRITES | {
    "register": _register_namespace,
    "update_namespace": _update_namespace,
    "delete_namespace": _delete_namespace,
    "rotate_controller": _replace_controller,
}


async def _state(env):
    namespaces = await env.db.fetch_all(
        "SELECT domain, controller_did, default_delivery_origin, deleted_at "
        "FROM {{tables.dns_namespaces}} ORDER BY domain"
    )
    return [dict(row) for row in namespaces], await race._namespace_state(env)


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_a_write_without_the_covering_payload_is_refused(env, operation):
    method, path, claims, body = await _WRITES[operation](env)
    before = await _state(env)

    refused = await send(env, method, path, claims, body, covering=False)

    assert refused.status_code == 401, refused.text
    detail = refused.json()["detail"]
    assert detail["code"] == "covering_request_required"
    # Nobody is sent to a program that cannot do it.
    sent_to_aweb = "Run it again with aweb" in detail["message"]
    assert sent_to_aweb is (operation != "rotate_team_key")
    assert ("aweb has no command for it yet" in detail["message"]) is not sent_to_aweb
    assert await _state(env) == before


@pytest.mark.parametrize("operation", ["register_address", "reassign_address"])
@pytest.mark.asyncio
async def test_a_signature_does_not_carry_another_body(env, operation):
    method, path, claims, body = await _WRITES[operation](env)
    another = {**body, **await race._address_holder(env, "another")}
    signed = controller_request_headers(
        *env.controller, claims, method, path, json.dumps(body).encode()
    )
    before = await _state(env)

    refused = await env.client.request(
        method,
        path,
        content=json.dumps(another).encode(),
        headers={**signed, "Content-Type": "application/json"},
    )

    assert refused.status_code == 401, refused.text
    assert await _state(env) == before
