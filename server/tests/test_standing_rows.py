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
        **_arguments(real_stack, planned), generation=proof, standing_issuer=ISSUER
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
        **_arguments(real_stack, planned), generation=proof, standing_issuer=ISSUER
    )
    await connect_agent(**_arguments(real_stack, planned), generation=proof)
    assert await _standing_row(real_stack, planned.agent_id) == {
        "standing_certificate_sha256": None,
        "standing_issuer": None,
    }
