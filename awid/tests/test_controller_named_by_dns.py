"""DNS says who may be a namespace's controller; only that key's signature acts.

While exact DNS names another key than the stored controller, neither writes:
the stored one is refused and the named one has not taken over. Reading DNS, by
anybody's unsigned reverify or by a write's own check, records that and changes
no controller and no epoch.
"""

from __future__ import annotations

import pytest

import test_controller_authority_race as race
import test_controller_covering_required as covering
from conftest import controller_auth
from test_controller_authority_race import DOMAIN, NAMESPACE
from test_controller_request_v2_http import keypair, send

env = race.env

_WRITES = {
    operation: prepare
    for operation, prepare in covering._WRITES.items()
    # A registration has no controller yet, and the PUT is how the key that DNS
    # names takes over.
    if operation not in ("register", "rotate_controller")
}


async def _name_in_dns(env, did_key):
    env.dns.controller_did = did_key
    checked = await env.client.post(f"{NAMESPACE}/reverify")
    assert checked.status_code == 200, checked.text
    return checked.json()


async def _epochs(env):
    rows = await env.db.fetch_all(
        "SELECT seq, did_key, continuity, retired_at FROM {{tables.id_namespace_epochs}} "
        "ORDER BY domain, seq"
    )
    return [dict(row) for row in rows]


@pytest.mark.asyncio
async def test_an_unsigned_reverify_changes_no_controller_and_no_epoch(env):
    epochs = await _epochs(env)
    before = (await env.client.get(NAMESPACE)).json()
    named = keypair()[1]

    recorded = await _name_in_dns(env, named)

    assert recorded["controller_did"] == env.controller[1]
    assert recorded["dns_controller_did"] == named
    assert "was not changed" in recorded["message"]
    # Readers, mail to the namespace's addresses among them, go on as before.
    assert recorded["verification_status"] == before["verification_status"]
    assert await _epochs(env) == epochs

    agreed = await _name_in_dns(env, env.controller[1])
    assert "dns_controller_did" not in agreed
    assert "message" not in agreed
    assert await _epochs(env) == epochs


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_no_controller_writes_while_dns_names_another_key(env, operation):
    method, path, claims, body = await _WRITES[operation](env)
    named = keypair()
    await _name_in_dns(env, named[1])
    before = await covering._state(env)

    stored = await send(env, method, path, claims, body)
    not_yet = await send(env, method, path, claims, body, signer=named)

    assert stored.status_code == 409, stored.text
    detail = stored.json()["detail"]
    assert detail["code"] == "controller_replaced_in_dns"
    assert named[1] in detail["message"]
    assert not_yet.status_code == 403, not_yet.text
    assert await covering._state(env) == before


@pytest.mark.parametrize("operation", _WRITES)
@pytest.mark.asyncio
async def test_the_controller_writes_again_once_dns_names_it_again(env, operation):
    method, path, claims, body = await _WRITES[operation](env)
    await _name_in_dns(env, keypair()[1])
    # DNS is put back, and nobody asks for a reverify.
    env.dns.controller_did = env.controller[1]

    admitted = await send(env, method, path, claims, body)

    assert admitted.status_code == 200, admitted.text


@pytest.mark.asyncio
async def test_the_key_dns_names_takes_over_by_signing_for_itself(env):
    named = keypair()
    await _name_in_dns(env, named[1])
    epochs = await _epochs(env)
    change = {"new_controller_did": named[1]}
    claims = {"domain": DOMAIN, "operation": "rotate_controller", **change}

    taken = await send(env, "PUT", NAMESPACE, claims, change, signer=named)

    assert taken.status_code == 200, taken.text
    assert taken.json()["controller_did"] == named[1]
    assert "dns_controller_did" not in taken.json()
    [*_, retired, opened] = await _epochs(env)
    assert retired["retired_at"] is not None
    assert (opened["did_key"], opened["continuity"]) == (named[1], "replaced")
    assert len(await _epochs(env)) == len(epochs) + 1

    method, path, claims, body = await covering._update_namespace(env)
    assert (
        await send(env, method, path, claims, body, signer=named)
    ).status_code == 200
    assert (await send(env, method, path, claims, body)).status_code == 403


@pytest.mark.asyncio
async def test_a_disputed_parent_authorizes_no_child(env):
    await _name_in_dns(env, keypair()[1])
    child, domain = keypair(), f"child.{DOMAIN}"

    refused = await env.client.post(
        "/v1/namespaces",
        json={"domain": domain},
        auth=controller_auth(
            child[0],
            domain=domain,
            operation="register",
            parent=(
                env.controller[0],
                "authorize_subdomain_registration",
                {"child_domain": domain, "controller_did": child[1]},
            ),
        ),
    )

    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "controller_replaced_in_dns"
    assert (await env.client.get(f"/v1/namespaces/{domain}")).status_code == 404
