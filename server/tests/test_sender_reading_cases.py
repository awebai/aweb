"""The clients' shared cases of a sender, through the MCP readers' decision.

test-vectors/trust/sender-label-v1.json is one file for Go, channel-core and
this reader (docs/identity-messaging-contract.md, "Readers that show a message's
text"). What only this reader does otherwise is named here.
"""

import json
from pathlib import Path

import pytest

from aweb.messaging.sender_membership import SenderMembership
from aweb.messaging.sender_reading import SenderStatus, _decide

FILE = json.loads(
    (
        Path(__file__).parents[2] / "test-vectors" / "trust" / "sender-label-v1.json"
    ).read_text()
)
# A sender with a permanent ID is the registry's to confirm, not this decision's.
CASES = [
    case
    for case in FILE["vectors"]
    if not (case["from_stable_id"] or "").startswith("did:aw:")
]


def _row(case, form):
    row = {"from_did": case["from_did"], "from_address": case["row_address"]}
    stable_id = case["from_stable_id"] or ""
    name = case["signed_from"] or ""
    if form == "signed_payload":
        signed = {"from_did": case["from_did"], "from": name}
        if stable_id:
            signed["from_stable_id"] = stable_id
        return row | {"signed_payload": json.dumps(signed)}
    sender = {
        "did": case["from_did"],
        "stable_id": stable_id,
        "address": name,
        "team_id": case["signed_team"] or "",
    }
    return row | {"encrypted_envelope": {"from": sender}}


def _expected(case, form, membership):
    # This reader asks no roster, so it never says that the team has no such member.
    if "roster" in case:
        return "verification_stale"
    # Plain text signs no team, so there is none to compare.
    other_team = case["signed_team"] not in (None, membership.team_id)
    if form == "signed_payload" and membership.team_id and other_team:
        return "verified"
    return case["expected"]["status"]


@pytest.mark.parametrize("form", ["signed_payload", "encrypted_envelope"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_a_sender_reads_as_the_clients_read_it(case, form):
    membership = SenderMembership.model_validate(
        case["sender_membership"]
        | {"team_id": case["sender_membership"].get("team_id") or ""}
    )
    status = _decide(_row(case, form), SenderStatus.VERIFIED, membership, ())
    assert status == _expected(case, form, membership)


def test_the_file_has_the_cases():
    assert FILE["schema"] == "aweb.trust.sender-label.v1"
    assert len(CASES) > 30
