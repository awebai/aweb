"""A namespace controller's write is admitted by the key current when it writes.

The controller key changes while the old controller's request is in flight: the
request must wait for the change and then be refused, whatever it writes.
"""

from __future__ import annotations

import asyncio

import pytest

from rotation_race_harness import blocked_backend
from test_certificates import _register_member_address
from test_controller_request_v2_http import keypair, send

NAMESPACE = "/v1/namespaces/local"


async def _address_holder(env, name):
    key, did_key = keypair()
    did_aw = await _register_member_address(
        env.client, *env.controller, "local", name, key, did_key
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
            "domain": "local",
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
        claims = {"domain": "local", "operation": operation, **claims}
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
    return [
        [dict(row) for row in await env.db.fetch_all(query)]
        for query in (
            "SELECT name, did_aw, deleted_at FROM {{tables.public_addresses}} ORDER BY name",
            "SELECT name, team_did_key, deleted_at FROM {{tables.teams}} ORDER BY name",
        )
    ]


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_a_write_in_flight_does_not_outlive_its_controller(
    controller_app, operation
):
    env = controller_app
    method, path, claims, body = await _WRITES[operation](env)
    before = await _namespace_state(env)

    async with asyncio.TaskGroup() as tasks:
        async with env.db.transaction() as rotation:
            await rotation.execute(
                "UPDATE {{tables.dns_namespaces}} SET controller_did = $1 "
                "WHERE domain = 'local'",
                keypair()[1],
            )
            pid = await rotation.fetch_value("SELECT pg_backend_pid()")
            request = tasks.create_task(send(env, method, path, claims, body))
            await blocked_backend(env.db, blocked_by=pid, request=request)

    refused = request.result()
    assert refused.status_code == 403, refused.text
    assert await _namespace_state(env) == before


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_the_current_controllers_write_is_admitted(controller_app, operation):
    method, path, claims, body = await _WRITES[operation](controller_app)

    admitted = await send(controller_app, method, path, claims, body)

    assert admitted.status_code == 200, admitted.text
