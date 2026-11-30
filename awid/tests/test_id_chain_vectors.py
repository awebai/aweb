"""Pure ancestry consumes final cases by name from the root vector authority."""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any
import pytest
from awid.id_certificates import (
    IDChainEvidence,
    IDCertificateError,
    RegisteredIdentity,
    nearest_registered_identity,
    request_disposition,
    status_cache_mode,
    status_request,
    verify_id_chain,
)
from awid.identity_observation import IdentityKind, IdentityKindObservation

V = json.loads(
    (
        Path(__file__).resolve().parents[2] / "docs/vectors/id-certificates-v1.json"
    ).read_text()
)


def inputs(case):
    status = copy.deepcopy(V["status_fixtures"][case["status"]])
    subject = dict(case["subject"], **case.get("subject_patch", {}))
    bundle: dict[str, object] | None = {
        "v": 1,
        "type": "aweb.id-chain",
        "certificates": [
            copy.deepcopy(V["certificates"][n]["signed"]) for n in case["chain"]
        ],
    }
    if not case["chain"] or case.get("presented_chain") is False:
        bundle = None
    epoch: dict[str, Any] = next(
        (e for e in reversed(status["namespace"]["epochs"]) if e["retired_at"] is None),
        {},
    )
    authority = case.get(
        "namespace_authority",
        {
            "domain": status["domain"],
            "dns_name": "_awid." + status["domain"],
            "inherited": False,
            "controller_key": epoch.get("did_key"),
        },
    )
    cache = case.get("cache", {"age_seconds": 0, "refresh": "not_needed"})
    evidence = (
        None
        if case.get("status_source") == "caller"
        else IDChainEvidence(status, authority, cache["age_seconds"])
    )
    return bundle, subject, evidence, status["domain"]


@pytest.mark.parametrize("case", V["verification_cases"], ids=lambda c: c["name"])
def test_final_identity_tree_verification_and_request_decision(case):
    bundle, subject, evidence, domain = inputs(case)
    result = verify_id_chain(bundle, subject=subject, evidence=evidence, domain=domain)
    assert result == case["expected"]
    observation = IdentityKindObservation(
        did_key=subject["did_key"],
        did_aw=subject["id"] if subject["id"].startswith("did:aw:") else "",
        result=result,
    )
    expected_kind = (
        IdentityKind(case["expected"]["kind"])
        if case["expected"]["identity_valid"] is True
        else IdentityKind.UNKNOWN
    )
    assert observation.kind is expected_kind
    for human_required, key in [(False, "ordinary"), (True, "human_required")]:
        assert (
            request_disposition(
                result,
                subject=subject,
                original_auth_passed=case["original_auth"] == "passed",
                human_required=human_required,
            )
            == case["expected_request"][key]
        )
    if "tree_lookup" in case:
        assert (status_request(bundle, subject, domain=domain) is not None) == case[
            "tree_lookup"
        ]
    if "expected_cache_mode" in case:
        c = case["cache"]
        assert status_cache_mode(c["age_seconds"]) == case["expected_cache_mode"]


def _expected_registered(case) -> RegisteredIdentity | None:
    """The chain's nearest did:aw, read from the vector data, not the verifier."""
    status = V["status_fixtures"][case["status"]]
    for name in reversed(case["chain"]):
        signed = V["certificates"][name]["signed"]
        identity = signed["certificate"]["id"]
        if identity.startswith("did:aw:"):
            row = next(i for i in status["identities"] if i["id"] == identity)
            return RegisteredIdentity(
                id=identity,
                certificate_sha256=hashlib.sha256(
                    json.dumps(
                        signed,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode()
                ).hexdigest(),
                did_key=row["key_history"][-1]["entry"]["new_did_key"],
            )
    return None


@pytest.mark.parametrize(
    "case",
    [c for c in V["verification_cases"] if c["expected"]["identity_valid"] is True],
    ids=lambda c: c["name"],
)
def test_the_nearest_registered_identity_of_a_verified_chain(case):
    bundle, subject, evidence, domain = inputs(case)
    assert nearest_registered_identity(
        bundle, subject=subject, evidence=evidence, domain=domain
    ) == _expected_registered(case)


def test_the_vectors_cover_a_registered_member_and_a_local_seat_under_one():
    valid = [
        c for c in V["verification_cases"] if c["expected"]["identity_valid"] is True
    ]
    subjects = {
        c["subject"]["id"].split(":")[1]
        for c in valid
        if _expected_registered(c) is not None
    }
    assert subjects == {"aw", "key"}


def test_omitted_global_domain_requires_private_resolution_input():
    subject = V["verification_cases"][0]["subject"] | {
        "id": V["keys"]["global_agent"]["did_aw"]
    }
    with pytest.raises(IDCertificateError) as exc:
        status_request(None, subject)
    assert exc.value.code == "evidence_unavailable"
    assert (
        verify_id_chain(None, subject=subject, evidence=None)["reason"]
        == "evidence_unavailable"
    )


def test_status_request_only_sends_global_ids_in_chain_order():
    bundle, subject, _, domain = inputs(V["verification_cases"][0])
    assert status_request(bundle, subject) == {
        "v": 1,
        "domain": domain,
        "ids": [V["keys"]["alice"]["did_aw"]],
    }
    assert status_request(None, subject, domain=domain) is None


def test_ancestry_does_not_reuse_decode_time_claimed_issuer_verdict():
    case = next(
        c
        for c in V["verification_cases"]
        if c["name"] == "old-local-signature-after-parent-rotation"
    )
    bundle, subject, evidence, domain = inputs(case)
    from awid.id_certificates import verify_id_certificate

    signed = bundle["certificates"][-1]
    verify_id_certificate(signed, issuer_key=signed["certificate"]["issuer_key"])
    assert (
        verify_id_chain(bundle, subject=subject, evidence=evidence, domain=domain)[
            "reason"
        ]
        == "stale_issuer_key"
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "extra",
        "duplicate",
        "missing",
        "wrong-domain",
        "over-limit",
        "revocation-after-witness",
    ],
)
def test_invalid_status_never_confers_authority(mutation):
    bundle, subject, evidence, domain = inputs(V["verification_cases"][0])
    s = evidence.status
    if mutation == "extra":
        s["unrecognized"] = True
    if mutation == "duplicate":
        s["identities"].append(copy.deepcopy(s["identities"][0]))
    if mutation == "missing":
        del s["missing"]
    if mutation == "wrong-domain":
        s["domain"] = "attacker.example"
    if mutation == "over-limit":
        s["missing"] = ["x" * 131072]
    if mutation == "revocation-after-witness":
        s["identities"][0]["revocation"] = {
            "revoked_at": "2026-10-26T00:10:00.000000Z",
            "effective_from": "2026-10-26T00:11:00.000000Z",
        }
    assert (
        verify_id_chain(bundle, subject=subject, evidence=evidence, domain=domain)[
            "reason"
        ]
        == "evidence_unavailable"
    )


def test_final_vector_names_include_the_isolated_authority_boundaries():
    names = [case["name"] for case in V["verification_cases"]]
    assert len(names) == len(set(names)) == 127
    assert {
        "namespace-overlapping-replaced-successor-unavailable",
        "namespace-unretired-predecessor-unavailable",
        "root-replacement-cutoff-in-historical-human-parent",
        "namespace-epoch-at-retirement-unavailable",
        "cached-status-age-60",
        "cached-status-age-61",
    } <= set(names)


@pytest.mark.parametrize(
    "change",
    [
        "missing",
        "unrelated-parent",
        "wrong-parent-key",
        "wrong-child-key",
        "wrong-dns-name",
        "extra",
    ],
)
def test_delegation_must_bind_the_discovered_parent_to_the_child(change):
    case = next(
        c for c in V["verification_cases"] if c["name"] == "delegated-child-authorized"
    )
    bundle, subject, evidence, domain = inputs(case)
    witness = evidence.status["namespace"]["delegation"]
    if change == "missing":
        del evidence.status["namespace"]["delegation"]
    elif change == "unrelated-parent":
        witness["parent_domain"] = "other.example"
    elif change == "wrong-parent-key":
        witness["parent_controller_key"] = V["keys"]["alice"]["did_key"]
    elif change == "wrong-child-key":
        witness["controller_key"] = V["keys"]["alice"]["did_key"]
    elif change == "wrong-dns-name":
        evidence.namespace_authority["dns_name"] = "_awid.other.example"
    elif change == "extra":
        witness["unrecognized"] = True
    assert (
        verify_id_chain(bundle, subject=subject, evidence=evidence, domain=domain)[
            "reason"
        ]
        == "evidence_unavailable"
    )
