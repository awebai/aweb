"""The positive local row for member standing (aeal.5.4).

A live connect binds the agents row to the exact checked credential's
fingerprint and the independently selected registry (docs/aweb-sot.md,
"Local membership evidence for standing"). A connect that cannot name the
selected registry leaves the row without standing evidence, so it never keeps
an earlier credential's binding.
"""

from contextlib import aclosing
from uuid import uuid4

import pytest
from awid.did import did_key_from_signing_key

from aweb.certificate_auth import verify_certificate_generation
from aweb.routes.connect import PlannedIdentityIds, connect_agent
from test_certificate_generation import _context, _registered_team
from test_connect_generation import _arguments
from messaging_actor_support import verified_member_chain


ISSUER = "https://registry.example"


async def _standing_row(stack, agent_id):
    row = await stack.aweb_db.fetch_one(
        "SELECT standing_certificate_sha256, standing_issuer FROM {{tables.agents}} WHERE agent_id=$1",
        agent_id,
    )
    return dict(row)


@pytest.mark.asyncio
async def test_live_connect_binds_the_checked_fingerprint_and_selected_issuer(
    real_stack,
):
    sdk, _team, member, certificate, header = await _registered_team(real_stack)
    planned = PlannedIdentityIds(agent_id=uuid4(), workspace_id=uuid4())
    async with aclosing(sdk):
        proof = await verify_certificate_generation(
            context=_context(real_stack, sdk),
            team_id=certificate["team_id"],
            encoded_certificate=header,
            member_did_key=did_key_from_signing_key(member),
        )
    await connect_agent(
        **_arguments(real_stack, planned),
        generation=proof,
        member_chain=verified_member_chain(
            {"did_key": did_key_from_signing_key(member)}
        ),
        standing_issuer=ISSUER,
    )
    assert await _standing_row(real_stack, planned.agent_id) == {
        "standing_certificate_sha256": proof.certificate_fingerprint,
        "standing_issuer": ISSUER,
    }


@pytest.mark.asyncio
async def test_connect_without_a_selected_issuer_clears_the_binding(real_stack):
    sdk, _team, member, certificate, header = await _registered_team(real_stack)
    planned = PlannedIdentityIds(agent_id=uuid4(), workspace_id=uuid4())
    async with aclosing(sdk):
        proof = await verify_certificate_generation(
            context=_context(real_stack, sdk),
            team_id=certificate["team_id"],
            encoded_certificate=header,
            member_did_key=did_key_from_signing_key(member),
        )
    await connect_agent(
        **_arguments(real_stack, planned),
        generation=proof,
        member_chain=verified_member_chain(
            {"did_key": did_key_from_signing_key(member)}
        ),
        standing_issuer=ISSUER,
    )
    await connect_agent(
        **_arguments(real_stack, planned),
        generation=proof,
        member_chain=verified_member_chain(
            {"did_key": did_key_from_signing_key(member)}
        ),
    )
    assert await _standing_row(real_stack, planned.agent_id) == {
        "standing_certificate_sha256": None,
        "standing_issuer": None,
    }


# Review return 2, item 1: every reused identity fact must come from the
# team's standing issuer.

TEAM_ISSUER = "https://registry.example"
OTHER = "https://other-registry.example"


@pytest.mark.parametrize(
    ("fact_issuers", "covering"),
    [
        ([], None),
        ([TEAM_ISSUER], TEAM_ISSUER),
        ([TEAM_ISSUER, TEAM_ISSUER, TEAM_ISSUER], TEAM_ISSUER),
        ([TEAM_ISSUER, OTHER], None),
        ([TEAM_ISSUER, None], None),
    ],
)
def test_one_issuer_must_cover_every_identity_fact(fact_issuers, covering):
    from aweb.routes.connect import covering_issuer

    assert covering_issuer(fact_issuers) == covering


def _row(**changes):
    row = {
        "standing_issuer": TEAM_ISSUER,
        "standing_did_aw": "did:aw:member",
        "standing_address": "example.test/member",
        "standing_identity_issuer": TEAM_ISSUER,
        "standing_id_chain": None,
        "standing_id_chain_result": '{"outcome": "verified", "kind": "agent"}',
    }
    row.update(changes)
    return row


@pytest.mark.parametrize(
    ("row", "cert_did_aw", "reusable"),
    [
        (_row(), "did:aw:member", True),
        (_row(standing_identity_issuer=None), "did:aw:member", False),
        (_row(standing_identity_issuer=OTHER), "did:aw:member", False),
        (_row(), "did:aw:someone-else", False),
        (
            _row(
                standing_did_aw=None,
                standing_address=None,
                standing_identity_issuer=None,
            ),
            "",
            True,
        ),
        (
            _row(
                standing_did_aw=None,
                standing_address=None,
                standing_identity_issuer=None,
                standing_id_chain='{"certificates": []}',
            ),
            "",
            False,
        ),
        (
            _row(
                standing_did_aw=None,
                standing_address=None,
                standing_id_chain='{"certificates": []}',
            ),
            "",
            True,
        ),
        (_row(standing_id_chain_result=None), "did:aw:member", False),
    ],
)
def test_reuse_needs_the_team_issuer_for_every_fact_including_a_local_chain(
    row, cert_did_aw, reusable
):
    from aweb.team_auth_deps import _reusable_identity

    evidence = _reusable_identity(row, {"member_did_aw": cert_did_aw})
    assert (evidence is not None) is reusable
