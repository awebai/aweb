"""The operator's own root acts (aweb-adyx.43.10): new-key recovery of the
holder's organisation and revoking a person under it. Signed only through
sign_operator, never routine signing and never over HTTP."""

import asyncio
import inspect
from dataclasses import replace
import subprocess
import sys

import pytest
from aweb_key_holder import http
from aweb_key_holder.keys import OPERATOR, ROUTINE, KeyStore, Refused
from awid.controller_signing import ControllerSigningContext, parse_controller_request
from awid.did import public_key_from_did
from nacl.signing import VerifyKey

PERSON = "did:aw:3XFUz4AGN27gawXT7cf8r2K6fiHK"


@pytest.fixture
def store(tmp_path):
    return KeyStore.create(tmp_path / "private", organisation="people.example.com")


def signing(store, act, descriptor=None):
    return ControllerSigningContext(
        parse_controller_request(act),
        descriptor or store.descriptor(),
        timestamp="2026-12-21T00:00:00Z",
        registry_origin="https://registry.example.com",
    )


def recovery(store, **change):
    return {
        "operation": "namespace_reset",
        "domain": "people.example.com",
        "new_controller_did": store.descriptor().did_key,
        **change,
    }


def revocation(**change):
    return {
        "operation": "id_revoke",
        "domain": "people.example.com",
        "id": PERSON,
        "expected_head": "sha256:" + "0" * 64,
        "effective_from": "2026-12-20T00:00:00Z",
        **change,
    }


@pytest.mark.parametrize("act", ["recovery", "revocation"])
def test_operator_signs_its_own_organisations_act_and_audits_it(store, act):
    context = signing(store, recovery(store) if act == "recovery" else revocation())
    did, signature = store.sign_operator(context)
    assert did == store.descriptor().did_key
    VerifyKey(public_key_from_did(did)).verify(context.signing_bytes(), signature)
    [audit] = store.audit()
    assert audit["operation"] == context.request.operation
    assert audit["actor"] == "operator"


def test_recovery_names_only_the_holders_own_key(store, tmp_path):
    other = KeyStore.create(tmp_path / "other", organisation="people.example.com")
    with pytest.raises(Refused, match="controller_mismatch"):
        store.sign_operator(
            signing(
                store, recovery(store, new_controller_did=other.descriptor().did_key)
            )
        )
    assert store.audit() == []


@pytest.mark.parametrize("act", ["recovery", "revocation"])
def test_another_organisation_is_refused_before_signing(store, act):
    foreign = (
        recovery(store, domain="example.com")
        if act == "recovery"
        else revocation(domain="example.com")
    )
    descriptor = store.descriptor()
    # The SDK refuses a context whose controller is for another domain, so
    # the foreign act is built against a matching descriptor: sign_operator
    # must still refuse it, because that is not the holder's own key.
    with pytest.raises(Refused, match="controller_mismatch"):
        store.sign_operator(
            signing(store, foreign, replace(descriptor, domain="example.com"))
        )
    assert store.audit() == []


def test_a_routine_act_is_not_an_operator_act(store):
    context = signing(
        store,
        {
            "operation": "namespace_register",
            "domain": "people.example.com",
            "controller_did": store.descriptor().did_key,
        },
    )
    with pytest.raises(Refused, match="operation_not_served"):
        store.sign_operator(context)
    assert store.audit() == []


@pytest.mark.parametrize("act", ["recovery", "revocation"])
def test_routine_signing_still_refuses_operator_acts(store, act):
    assert not OPERATOR & ROUTINE
    context = signing(store, recovery(store) if act == "recovery" else revocation())
    with pytest.raises(Refused, match="operation_not_served"):
        store.sign_controller(context, actor="operator")
    assert store.audit() == []


def test_no_http_route_reaches_operator_signing():
    assert "sign_operator" not in inspect.getsource(http)


@pytest.mark.parametrize("command", ["recover", "revoke-person"])
def test_operator_commands_are_available(command, tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "aweb_key_holder.cli", "--state", str(tmp_path / "absent"),
         command, "--help"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr


class Registry:
    """What the commands ask of the registry, answered from a fixed status;
    controller_request signs exactly as the SDK would, through the signer."""

    def __init__(self, status):
        self.status, self.sent = status, []

    async def fetch_id_certificate_status(self, domain, request, *, registry_origin):
        return self.status

    async def controller_request(self, request, *, controllers, signer):
        context = ControllerSigningContext(
            request, controllers["controller"],
            timestamp="2026-12-21T00:00:00Z", registry_origin="https://registry.example.com",
        )  # fmt: skip
        signer(context)
        self.sent.append(request.parameters)
        return {"ok": True}


def held(person, head="sha256:" + "1" * 64):
    return {
        "identities": [{"id": person, "current_certificate_id": head}],
        "missing": [],
    }


def test_revoke_person_refuses_an_id_outside_the_organisation_before_signing(store):
    from aweb_key_holder.cli import revoke_person

    registry = Registry({"identities": [], "missing": [PERSON]})
    with pytest.raises(Refused, match="person_not_in_organisation"):
        asyncio.run(revoke_person(store, registry, PERSON, None, registry_origin="x"))
    assert registry.sent == [] and store.audit() == []


def test_revoke_person_signs_at_the_current_head_with_the_cutoff_as_wire_time(store):
    from aweb_key_holder.cli import revoke_person

    registry = Registry(held(PERSON))
    answer = asyncio.run(
        revoke_person(store, registry, PERSON, "2026-12-20T10:00:00+01:00", registry_origin="x")
    )  # fmt: skip
    assert answer["signed"] == {
        "operation": "id_revoke",
        "domain": "people.example.com",
        "id": PERSON,
        "expected_head": "sha256:" + "1" * 64,
        "effective_from": "2026-12-20T09:00:00.000000Z",
    }
    assert [a["operation"] for a in store.audit()] == ["id_revoke"]


@pytest.mark.parametrize("cutoff", ["2026-12-20T09:00:00", "yesterday"])
def test_revoke_person_refuses_a_cutoff_without_its_zone(store, cutoff):
    from aweb_key_holder.cli import revoke_person

    registry = Registry(held(PERSON))
    with pytest.raises(Refused, match="cutoff_invalid"):
        asyncio.run(revoke_person(store, registry, PERSON, cutoff, registry_origin="x"))
    assert registry.sent == [] and store.audit() == []


def test_recover_refuses_another_organisation_before_signing(store):
    from aweb_key_holder.cli import recover

    registry = Registry({})
    with pytest.raises(Refused, match="organisation_mismatch"):
        asyncio.run(recover(store, registry, "example.com"))
    assert registry.sent == [] and store.audit() == []
    answer = asyncio.run(recover(store, registry, "people.example.com"))
    assert answer["signed"]["new_controller_did"] == store.descriptor().did_key
