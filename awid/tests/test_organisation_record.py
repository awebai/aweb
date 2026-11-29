"""Verify the new wire value and preserve the released namespace update."""

import base64
import hashlib
import json

import httpx
import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid.controller_signing import (
    ControllerDescriptor,
    ControllerSigningError,
    build_controller_payload,
    controller_http_plan,
    parse_controller_object,
    parse_controller_request,
    sign_controller_object,
)
from awid.did import did_key_from_signing_key, stable_id_from_did_key
from awid.id_tree_requests import covering_payload
from awid.organisation_record import (
    validate_organisation_record,
    verify_organisation_record,
)
from awid.registry import RegistryClient, RegistryError

DOMAIN = "example.com"
ORIGIN = "https://registry.example"
PATH = f"/v1/namespaces/{DOMAIN}"
TIME = "2026-11-29T00:00:00Z"
SEED = bytes(range(32))
CONTROLLER_KEY = did_key_from_signing_key(SEED)
OTHER_KEY = did_key_from_signing_key(bytes(range(1, 33)))
CONTROLLER = ControllerDescriptor("namespace", DOMAIN, CONTROLLER_KEY, "namespace-1", 1)
PERSON = stable_id_from_did_key(OTHER_KEY)
AGENT = stable_id_from_did_key(did_key_from_signing_key(bytes(range(2, 34))))


@pytest.fixture
def record():
    return {
        "v": 1,
        "domain": DOMAIN,
        "issuer": ORIGIN,
        "definition_commit": "c" * 40,
        "every_agent_answers_to_a_person": True,
        "admin_team_id": f"admin:{DOMAIN}",
        "admitted_people": [PERSON],
        "teams": [
            {
                "team_id": f"admin:{DOMAIN}",
                "people": [PERSON],
                "machine_ids": ["build-1"],
                "permanent_agents": [{"did_aw": AGENT, "owner_did_aw": PERSON}],
                "operations": [],
            },
            {
                "team_id": f"stewards:{DOMAIN}",
                "people": [PERSON],
                "machine_ids": [],
                "permanent_agents": [],
                "operations": ["admins.admit"],
            },
        ],
    }


def _sign(context):
    return CONTROLLER_KEY, SigningKey(SEED).sign(context.signing_bytes()).signature


@pytest_asyncio.fixture
async def signed_record(record):
    request = parse_controller_object(
        {"operation": "organisation_record_sign", "domain": DOMAIN, "record": record}
    )
    return await sign_controller_object(
        request, controller=CONTROLLER, signer=_sign, registry_origin=ORIGIN
    )


def _verify(signed_record, **overrides):
    return verify_organisation_record(
        signed_record,
        **{
            "domain": DOMAIN,
            "registry_origin": ORIGIN,
            "controller_did_key": CONTROLLER_KEY,
            **overrides,
        },
    )


@pytest.mark.asyncio
async def test_signing_and_verification_bind_origin_controller_and_content(
    signed_record, record
):
    assert _verify(signed_record) == record
    wire = (
        b"aweb.organisation-record/1\n"
        + json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    )
    expected = SigningKey(SEED).sign(wire).signature
    assert signed_record["signature"] == base64.urlsafe_b64encode(
        expected
    ).decode().rstrip("=")
    wrong_alphabet = base64.b64encode(expected).decode().rstrip("=")
    assert wrong_alphabet != signed_record["signature"]
    with pytest.raises(ValueError):
        _verify({**signed_record, "signature": wrong_alphabet})
    for overrides in (
        {"domain": "other.example"},
        {"registry_origin": "https://other.example"},
        {"controller_did_key": OTHER_KEY},
    ):
        with pytest.raises(ValueError):
            _verify(signed_record, **overrides)
    signed_record["record"]["definition_commit"] = "b" * 40
    with pytest.raises(ValueError):
        _verify(signed_record)


@pytest.mark.asyncio
async def test_signature_covers_the_explicit_applied_person_rule(record):
    record["every_agent_answers_to_a_person"] = False
    request = parse_controller_object(
        {"operation": "organisation_record_sign", "domain": DOMAIN, "record": record}
    )
    signed = await sign_controller_object(
        request, controller=CONTROLLER, signer=_sign, registry_origin=ORIGIN
    )
    assert _verify(signed)["every_agent_answers_to_a_person"] is False
    signed["record"]["every_agent_answers_to_a_person"] = True
    with pytest.raises(ValueError):
        _verify(signed)


@pytest.mark.asyncio
@pytest.mark.parametrize("rule", [True, False])
async def test_admin_team_with_only_an_ownerless_declared_permanent_agent(record, rule):
    record["definition_commit"] = None
    record["every_agent_answers_to_a_person"] = rule
    record["admitted_people"] = []
    admin = record["teams"][0]
    record["teams"] = [admin]
    admin["people"] = []
    admin["machine_ids"] = []
    del admin["permanent_agents"][0]["owner_did_aw"]

    request = parse_controller_object(
        {"operation": "organisation_record_sign", "domain": DOMAIN, "record": record}
    )
    signed = await sign_controller_object(
        request, controller=CONTROLLER, signer=_sign, registry_origin=ORIGIN
    )
    assert _verify(signed) == record
    assert json.loads(
        controller_http_plan(_update(organisation_record=signed)).body
    ) == {"organisation_record": signed}


@pytest.mark.parametrize("rule", [True, False])
def test_admin_team_needs_a_person_or_permanent_agent(record, rule):
    record["every_agent_answers_to_a_person"] = rule
    record["teams"][0]["people"] = []
    record["teams"][0]["permanent_agents"] = []
    with pytest.raises(ValueError, match="admin team has no members"):
        validate_organisation_record(record, domain=DOMAIN)


@pytest.mark.parametrize("rule", [True, False])
def test_permanent_agent_can_name_an_agent_declared_in_another_team(record, rule):
    record["every_agent_answers_to_a_person"] = rule
    owner = stable_id_from_did_key(CONTROLLER_KEY)
    record["teams"][0]["permanent_agents"][0]["owner_did_aw"] = owner
    record["teams"][1]["permanent_agents"] = [{"did_aw": owner}]
    assert validate_organisation_record(record, domain=DOMAIN) == record


def test_permanent_agent_owner_must_be_declared_or_admitted(record):
    record["teams"][0]["permanent_agents"][0]["owner_did_aw"] = stable_id_from_did_key(
        CONTROLLER_KEY
    )
    with pytest.raises(
        ValueError, match="permanent agent owner is absent from the record"
    ):
        validate_organisation_record(record, domain=DOMAIN)


def test_present_permanent_agent_owner_must_be_an_identity(record):
    record["teams"][0]["permanent_agents"][0]["owner_did_aw"] = None
    with pytest.raises(ValueError, match="invalid organisation record did:aw"):
        validate_organisation_record(record, domain=DOMAIN)


@pytest.mark.parametrize("value", [None, 0, "false"])
def test_person_rule_must_be_an_explicit_boolean(record, value):
    if value is None:
        del record["every_agent_answers_to_a_person"]
    else:
        record["every_agent_answers_to_a_person"] = value
    with pytest.raises(ControllerSigningError):
        parse_controller_object(
            {
                "operation": "organisation_record_sign",
                "domain": DOMAIN,
                "record": record,
            }
        )


@pytest.mark.parametrize(
    "field, value",
    [
        ("name", "Ana"),
        ("address", "ana@example.com"),
        ("admitted_people", ["ana"]),
        ("admitted_people", [PERSON, PERSON]),
    ],
)
def test_closed_projection_refuses_display_data_and_invalid_ids(record, field, value):
    record[field] = value
    with pytest.raises(ControllerSigningError):
        parse_controller_object(
            {
                "operation": "organisation_record_sign",
                "domain": DOMAIN,
                "record": record,
            }
        )


@pytest.mark.parametrize(
    "operations", [["admins.admit"], ["teams.create", "teams.create"], ["free text"]]
)
def test_record_refuses_ambiguous_or_invalid_operation_assignments(record, operations):
    record["teams"][0]["operations"] = operations
    with pytest.raises(ControllerSigningError):
        parse_controller_object(
            {
                "operation": "organisation_record_sign",
                "domain": DOMAIN,
                "record": record,
            }
        )


def _update(**fields):
    return parse_controller_request(
        {"operation": "namespace_update", "domain": DOMAIN, **fields}
    )


def _cover(request):
    return build_controller_payload(
        request, controller=CONTROLLER, timestamp=TIME, registry_origin=ORIGIN
    )


@pytest.mark.parametrize("default", [None, "https://delivery.example"])
def test_origin_only_update_preserves_exact_previous_bytes(default):
    request = _update(default_delivery_origin=default)
    body = json.dumps(
        {"default_delivery_origin": default}, separators=(",", ":")
    ).encode()
    assert controller_http_plan(request).body == body
    assert _cover(request) == covering_payload(
        aud=ORIGIN,
        method="PATCH",
        path=PATH,
        domain=DOMAIN,
        operation="update_namespace",
        body=body,
        timestamp=TIME,
        claims={"default_delivery_origin": default or ""},
    )


@pytest.mark.asyncio
async def test_record_patch_carries_the_exact_nested_value_and_proof(signed_record):
    request = _update(organisation_record=signed_record)
    plan = controller_http_plan(request)
    assert json.loads(plan.body) == {"organisation_record": signed_record}
    assert (
        json.loads(_cover(request))["body_sha256"]
        == hashlib.sha256(plan.body).hexdigest()
    )
    both = _update(organisation_record=signed_record, default_delivery_origin=None)
    assert (
        json.loads(controller_http_plan(both).body)["default_delivery_origin"] is None
    )
    assert json.loads(_cover(both))["default_delivery_origin"] == ""

    def capture(http_request):
        assert http_request.method == "PATCH"
        assert str(http_request.url) == ORIGIN + PATH
        assert http_request.content == plan.body
        assert "X-AWEB-Signed-Payload" in http_request.headers
        return httpx.Response(
            200, json={"domain": DOMAIN, "organisation_record": signed_record}
        )

    client = RegistryClient(registry_url=ORIGIN, transport=httpx.MockTransport(capture))
    try:
        assert (
            await client.controller_request(
                request, controllers={"controller": CONTROLLER}, signer=_sign
            )
        )["organisation_record"] == signed_record
        signed_record["record"]["definition_commit"] = "b" * 40
        with pytest.raises(ControllerSigningError):
            _cover(_update(organisation_record=signed_record))
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_verified_read_uses_selected_origin_and_distinguishes_absence(
    signed_record, record
):
    response = {
        "domain": DOMAIN,
        "controller_did": CONTROLLER_KEY,
        "organisation_record": signed_record,
    }
    duplicate = False

    def serve(request):
        assert request.method == "GET"
        assert str(request.url) == ORIGIN + PATH
        assert request.headers["Cache-Control"] == "no-cache"
        if duplicate:
            return httpx.Response(
                200, content=json.dumps(response)[:-1] + ',"organisation_record":null}'
            )
        return httpx.Response(200, json=response)

    client = RegistryClient(registry_url=ORIGIN, transport=httpx.MockTransport(serve))
    try:
        assert (
            await client.get_public_organisation_record(
                DOMAIN, controller_did_key=CONTROLLER_KEY
            )
            == record
        )
        with pytest.raises(RegistryError, match="invalid organisation record"):
            await client.get_public_organisation_record(
                DOMAIN, controller_did_key=OTHER_KEY
            )
        response["controller_did"] = OTHER_KEY
        with pytest.raises(RegistryError, match="invalid organisation record"):
            await client.get_public_organisation_record(
                DOMAIN, controller_did_key=CONTROLLER_KEY
            )
        response["controller_did"] = CONTROLLER_KEY
        duplicate = True
        with pytest.raises(RegistryError, match="invalid organisation record"):
            await client.get_public_organisation_record(
                DOMAIN, controller_did_key=CONTROLLER_KEY
            )
        duplicate = False
        del response["organisation_record"]
        assert (
            await client.get_public_organisation_record(
                DOMAIN, controller_did_key=CONTROLLER_KEY
            )
            is None
        )
    finally:
        await client.aclose()
