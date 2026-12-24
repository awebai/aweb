"""The registry serves the signed organisation record: real AWID, PostgreSQL and Redis.

docs/awid-sot.md, "Organisation record wire": the existing controller-signed
PATCH /v1/namespaces/{domain} publishes the exact signed record in the
namespace update transaction, and the public GET returns it with its applied
commit. Origin-only updates keep their format; omission preserves each field.
"""

from __future__ import annotations

import base64
import json
import os

import httpx
import pytest
from nacl.signing import SigningKey

from awid.controller_signing import (
    ControllerDescriptor,
    parse_controller_object,
    parse_controller_request,
    sign_controller_object,
)
from awid.did import stable_id_from_did_key
from awid.organisation_record import organisation_record_signing_bytes
from awid.registry import RegistryClient, RegistryError
from awid_service.testing import FIXTURE_CLIENT_SECONDS

from conftest import (
    CONTROLLER_ORIGIN as ORIGIN,
    controller_keypair as keypair,
    controller_request_headers,
    send_controller_request as send,
)

DOMAIN = "local"
PATH = f"/v1/namespaces/{DOMAIN}"
DELIVERY = "https://delivery.example"


def _record(env, *, commit="c" * 40, rule=True, owner=True, issuer=ORIGIN):
    agent = {"did_aw": stable_id_from_did_key(env.team[1])}
    if owner:
        agent["owner_did_aw"] = stable_id_from_did_key(env.controller[1])
    return {
        "v": 1,
        "domain": DOMAIN,
        "issuer": issuer,
        "definition_commit": commit,
        "every_agent_answers_to_a_person": rule,
        "admin_team_id": f"admin:{DOMAIN}",
        "teams": [
            {
                "team_id": f"admin:{DOMAIN}",
                "machine_ids": ["build-1"],
                "permanent_agents": [agent],
                "operations": [],
            }
        ],
    }


def _signer(key, did):
    return lambda context: (
        did,
        SigningKey(key).sign(context.signing_bytes()).signature,
    )


def _descriptor(did):
    return ControllerDescriptor("namespace", DOMAIN, did, "namespace-1", 1)


async def _signed(record, *, by):
    key, did = by
    request = parse_controller_object(
        {"operation": "organisation_record_sign", "domain": DOMAIN, "record": record}
    )
    return await sign_controller_object(
        request,
        controller=_descriptor(did),
        signer=_signer(key, did),
        registry_origin=ORIGIN,
    )


def _client(env):
    # A fresh client IP, as the fixture's own client has: the limiter is real.
    ip = "127." + ".".join(str(n) for n in os.urandom(3))
    return RegistryClient(
        registry_url=ORIGIN,
        transport=httpx.ASGITransport(app=env.app, client=(ip, 12345)),
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )


async def _publish(env, **fields):
    """The custody owner's controller-signed namespace update, through the SDK."""
    key, did = env.controller
    request = parse_controller_request(
        {"operation": "namespace_update", "domain": DOMAIN, **fields}
    )
    client = _client(env)
    try:
        return await client.controller_request(
            request,
            controllers={"controller": _descriptor(did)},
            signer=_signer(key, did),
        )
    finally:
        await client.aclose()


async def _read(env):
    """The verified public read, under the independently known controller."""
    client = _client(env)
    try:
        return await client.get_public_organisation_record(
            DOMAIN, controller_did_key=env.controller[1]
        )
    finally:
        await client.aclose()


async def _stored(env):
    row = await env.db.fetch_one(
        "SELECT default_delivery_origin, organisation_record "
        "FROM {{tables.dns_namespaces}} WHERE domain = $1 AND deleted_at IS NULL",
        DOMAIN,
    )
    record = row["organisation_record"]
    return row["default_delivery_origin"], (
        json.loads(record) if isinstance(record, str) else record
    )


async def _public(env):
    response = await env.client.get(PATH)
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("rule", [True, False])
async def test_a_published_record_is_read_back_verified_with_its_commit(
    controller_app, rule
):
    env = controller_app
    assert "organisation_record" not in await _public(env)
    assert await _read(env) is None

    first = _record(env, rule=rule)
    published = await _publish(
        env, organisation_record=await _signed(first, by=env.controller)
    )
    assert published["organisation_record"]["record"] == first
    assert await _read(env) == first

    # A later apply advances the commit with its record, in one update.
    second = _record(env, commit="d" * 40, rule=rule, owner=False)
    signed = await _signed(second, by=env.controller)
    await _publish(env, organisation_record=signed)
    assert (await _public(env))["organisation_record"] == signed
    assert await _read(env) == second
    assert (await _stored(env))[1] == signed

    # The verified read refuses a record under a key that is not the controller.
    client = _client(env)
    try:
        with pytest.raises(RegistryError, match="invalid organisation record"):
            await client.get_public_organisation_record(
                DOMAIN, controller_did_key=keypair()[1]
            )
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_each_update_preserves_what_it_omits_and_null_clears_the_origin(
    controller_app,
):
    env = controller_app
    await _publish(env, default_delivery_origin=DELIVERY)
    signed = await _signed(_record(env), by=env.controller)

    # Record only: the origin is kept.
    await _publish(env, organisation_record=signed)
    assert await _stored(env) == (DELIVERY, signed)

    # Origin only, in its existing format: the record is kept.
    other = "https://other-delivery.example"
    await _publish(env, default_delivery_origin=other)
    assert await _stored(env) == (other, signed)
    public = await _public(env)
    assert (public["default_delivery_origin"], public["organisation_record"]) == (
        other,
        signed,
    )

    # Explicit null clears the origin and keeps the record.
    await _publish(env, default_delivery_origin=None)
    assert await _stored(env) == (None, signed)

    # Both in one update.
    next_signed = await _signed(_record(env, commit="e" * 40), by=env.controller)
    await _publish(
        env, organisation_record=next_signed, default_delivery_origin=DELIVERY
    )
    assert await _stored(env) == (DELIVERY, next_signed)


async def _refused(env, body, *, status, signer=None, covering=True, overrides=None):
    before = await _stored(env)
    claims = {"domain": DOMAIN, "operation": "update_namespace"}
    if "default_delivery_origin" in body:
        claims["default_delivery_origin"] = body["default_delivery_origin"] or ""
    response = await send(
        env,
        "PATCH",
        PATH,
        claims,
        body,
        signer=signer,
        covering=covering,
        overrides=overrides,
    )
    assert response.status_code == status, response.text
    assert await _stored(env) == before
    return response


@pytest.mark.asyncio
async def test_a_record_write_needs_the_covering_proof(controller_app):
    env = controller_app
    await _publish(
        env, organisation_record=await _signed(_record(env), by=env.controller)
    )
    signed = await _signed(_record(env, commit="d" * 40), by=env.controller)
    # The legacy form signs no body, so it cannot carry a record.
    await _refused(env, {"organisation_record": signed}, status=401, covering=False)


@pytest.mark.asyncio
async def test_only_the_current_controller_publishes(controller_app):
    env = controller_app
    await _publish(
        env, organisation_record=await _signed(_record(env), by=env.controller)
    )
    other = keypair()
    # The record is the controller's, but another key signs the request.
    signed = await _signed(_record(env, commit="d" * 40), by=env.controller)
    await _refused(env, {"organisation_record": signed}, status=403, signer=other)
    # The request is the controller's, but another key signed the record.
    forged = await _signed(_record(env, commit="d" * 40), by=other)
    await _refused(env, {"organisation_record": forged}, status=422)


@pytest.mark.asyncio
async def test_a_record_must_name_this_registry_and_namespace(controller_app):
    env = controller_app
    await _publish(
        env, organisation_record=await _signed(_record(env), by=env.controller)
    )
    # The SDK will not sign for another origin, so sign the bytes directly.
    other_issuer = _record(env, issuer="https://other-registry.example")
    signature = (
        SigningKey(env.controller[0])
        .sign(organisation_record_signing_bytes(other_issuer, domain=DOMAIN))
        .signature
    )
    elsewhere = {
        "record": other_issuer,
        "signature": base64.urlsafe_b64encode(signature).decode().rstrip("="),
    }
    await _refused(env, {"organisation_record": elsewhere}, status=422)
    signed = await _signed(_record(env, commit="d" * 40), by=env.controller)
    tampered = json.loads(json.dumps(signed))
    tampered["record"]["definition_commit"] = "f" * 40
    await _refused(env, {"organisation_record": tampered}, status=422)


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["admitted_people", "people"])
async def test_a_record_carrying_people_is_refused(controller_app, field):
    env = controller_app
    await _publish(
        env, organisation_record=await _signed(_record(env), by=env.controller)
    )
    signed = await _signed(_record(env, commit="d" * 40), by=env.controller)
    if field == "admitted_people":
        signed["record"]["admitted_people"] = []
    else:
        signed["record"]["teams"][0]["people"] = []
    await _refused(env, {"organisation_record": signed}, status=422)


@pytest.mark.asyncio
async def test_the_covering_proof_binds_the_whole_body(controller_app):
    env = controller_app
    await _publish(
        env, organisation_record=await _signed(_record(env), by=env.controller)
    )
    signed = await _signed(_record(env, commit="d" * 40), by=env.controller)
    # Signed over an origin-only body, sent with the record.
    await _refused(
        env,
        {"organisation_record": signed},
        status=401,
        overrides={"body_sha256": "0" * 64},
    )


@pytest.mark.asyncio
async def test_a_record_with_a_duplicate_member_name_is_refused(controller_app):
    env = controller_app
    await _publish(
        env, organisation_record=await _signed(_record(env), by=env.controller)
    )
    before = await _stored(env)
    signed = await _signed(_record(env, commit="d" * 40), by=env.controller)
    exact = json.dumps({"organisation_record": signed}, separators=(",", ":"))
    # The same member twice, the signed value last: a lenient parser keeps
    # it silently and the signature still verifies, so only a strict parse
    # refuses the body.
    assert exact.count('"record":{') == 1
    duplicated = exact.replace(
        '"record":{', '"record":{"definition_commit":"' + "f" * 40 + '",', 1
    ).encode()
    key, did = env.controller
    headers = controller_request_headers(
        key,
        did,
        {"domain": DOMAIN, "operation": "update_namespace"},
        "PATCH",
        PATH,
        duplicated,
    )
    response = await env.client.patch(
        PATH,
        content=duplicated,
        headers={**headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 422, response.text
    assert await _stored(env) == before


@pytest.mark.asyncio
async def test_founding_is_create_only_while_ordinary_apply_still_replaces(
    controller_app,
):
    env = controller_app
    first = await _signed(_record(env), by=env.controller)
    claims = {"domain": DOMAIN, "operation": "update_namespace"}
    body = {"organisation_record": first, "organisation_record_create_only": True}
    created = await send(env, "PATCH", PATH, claims, body)
    assert created.status_code == 200, created.text
    assert (await _public(env))["organisation_record"] == first

    # Even an identical first-write replay is refused by the atomic owner.
    # The caller reconciles the original public record after a lost response.
    replay = await _refused(env, body, status=409)
    assert replay.json()["detail"]["code"] == "organisation_already_founded"
    second = await _signed(_record(env, commit="d" * 40), by=env.controller)
    conflict = await _refused(
        env,
        {"organisation_record": second, "organisation_record_create_only": True},
        status=409,
    )
    assert conflict.json()["detail"]["code"] == "organisation_already_founded"
    await _publish(env, organisation_record=second)
    assert (await _public(env))["organisation_record"] == second


@pytest.mark.asyncio
async def test_the_create_only_flag_is_covered_and_needs_a_record(controller_app):
    env = controller_app
    signed = await _signed(_record(env), by=env.controller)
    claims = {"domain": DOMAIN, "operation": "update_namespace"}
    original = json.dumps(
        {"organisation_record": signed}, separators=(",", ":")
    ).encode()
    import hashlib

    await _refused(
        env,
        {"organisation_record": signed, "organisation_record_create_only": True},
        status=401,
        overrides={"body_sha256": hashlib.sha256(original).hexdigest()},
    )
    await _refused(env, {"organisation_record_create_only": True}, status=422)
    await _refused(
        env,
        {"organisation_record_create_only": True, "default_delivery_origin": DELIVERY},
        status=422,
    )
    response = await send(
        env,
        "PATCH",
        PATH,
        claims,
        {"organisation_record": signed, "organisation_record_create_only": True},
    )
    assert response.status_code == 200, response.text


@pytest.mark.asyncio
async def test_concurrent_founders_cannot_replace_each_others_record(controller_app):
    import asyncio

    env = controller_app
    candidates = [
        await _signed(_record(env, commit=c * 40), by=env.controller)
        for c in ("c", "d")
    ]
    answers = await asyncio.gather(
        *[
            send(
                env,
                "PATCH",
                PATH,
                {"domain": DOMAIN, "operation": "update_namespace"},
                {
                    "organisation_record": signed,
                    "organisation_record_create_only": True,
                },
            )
            for signed in candidates
        ]
    )
    assert sorted(answer.status_code for answer in answers) == [200, 409], [
        answer.text for answer in answers
    ]
    winner = next(i for i, answer in enumerate(answers) if answer.status_code == 200)
    assert (await _public(env))["organisation_record"] == candidates[winner]
