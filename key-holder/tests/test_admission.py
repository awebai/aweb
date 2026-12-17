"""The private admission bridge reuses the released queue wire and custody."""

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from aweb_key_holder.admission import Admission
from aweb_key_holder.keys import KeyStore, Refused
from awid.controller_signing import ControllerSigningContext, parse_controller_object
from awid.did import generate_keypair, public_key_from_did
from awid.did import did_from_public_key
from awid.team_certificate import decode_team_certificate
from nacl.signing import VerifyKey


@pytest.mark.asyncio
async def test_protected_admission_signs_only_the_typed_team_messages(tmp_path):
    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    team = store.create_team_key("main")
    worker = Admission(
        store, None, team="main", service="https://service.example/api", holder="holder"
    )
    verify = VerifyKey(public_key_from_did(team.did_key))

    async def call(operation, parameters):
        expires = datetime.now(UTC) + timedelta(seconds=30)
        return await worker.dispatch(
            {
                "operation": operation,
                "parameters": parameters,
                "deadline": expires.isoformat(),
            },
            lambda: None,
        )

    listed = await call("admission_list", None)
    assert json.loads(listed["statement"]) == {
        "team_id": "main:example.test",
        "service_url": "https://service.example",
        "holder": "holder",
        "made_at": json.loads(listed["statement"])["made_at"],
    }
    verify.verify(
        b"aweb.team-admission-list/1\n" + listed["statement"].encode(),
        base64.b64decode(listed["signature"] + "=="),
    )

    _, public = generate_keypair()
    member = did_from_public_key(public)
    issued = await call(
        "certificate_issue", {"member_did_key": member, "alias": "agent"}
    )
    header = issued["encoded_certificate"]
    certificate = decode_team_certificate(header)
    assert certificate["member_did_key"] == member
    assert certificate["identity_scope"] == "local"
    assert certificate["team_did_key"] == team.did_key
    response = {
        "team_id": "main:example.test",
        "service_url": "https://service.example",
        "request_sha256": "a" * 64,
        "certificate": header,
    }
    text = json.dumps(response, separators=(",", ":"))
    answered = await call("admission_answer", {"answer": text, "requester": member})
    assert answered["answer"] == text
    verify.verify(
        b"aweb.team-admission-answer/1\n" + text.encode(),
        base64.b64decode(answered["signature"] + "=="),
    )
    with pytest.raises(Refused, match="request_invalid"):
        await call(
            "admission_answer",
            {
                "answer": json.dumps({**response, "team_id": "admin:example.test"}),
                "requester": member,
            },
        )
    with pytest.raises(Refused, match="request_invalid"):
        await call(
            "admission_answer",
            {
                "answer": json.dumps(
                    {**response, "service_url": "https://wrong.example"}
                ),
                "requester": member,
            },
        )
    with pytest.raises(Refused, match="operation_not_served"):
        await call("organisation_record_sign", {})
    with pytest.raises(Refused, match="operation_not_served"):
        await call("sign", {"payload": text})
    audit = list(reversed(store.audit()))
    assert sorted(item["operation"] for item in audit) == [
        "team_admission_answer",
        "team_admission_list",
        "team_certificate_issue",
    ]
    assert all(
        item["approval"] is None and item["key"] == team.did_key for item in audit
    )

    assert (
        next(item for item in audit if item["operation"] == "team_admission_answer")[
            "actor"
        ]
        == member
    )


def test_fresh_protected_store_cannot_sign_the_required_organisation_record(tmp_path):
    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    domain = store.descriptor().domain
    issuer = "https://registry.example"
    request = parse_controller_object(
        {
            "operation": "organisation_record_sign",
            "domain": domain,
            "record": {
                "v": 1,
                "domain": domain,
                "issuer": issuer,
                "definition_commit": None,
                "every_agent_answers_to_a_person": True,
                "admin_team_id": f"admin:{domain}",
                "teams": [
                    {
                        "team_id": f"{team}:{domain}",
                        "operations": [],
                        "machine_ids": [],
                        "permanent_agents": [],
                    }
                    for team in ("admin", "main")
                ],
            },
        }
    )
    context = ControllerSigningContext(
        request, store.descriptor(), registry_origin=issuer
    )
    assert context.signing_bytes()
    with pytest.raises(Refused, match="operation_not_served"):
        store.sign_controller(context, actor="operator")
    assert not store.audit()
