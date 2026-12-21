"""Revoking an ID reaches its registry's feed, through two real registries and aweb.

docs/awid-sot.md:1470-1477: revoking an identity, or any ancestor in its
verified chain, ends the affected credentials' standing, and the registry
appends their handles. docs/aweb-sot.md:284-288: once that feed range is
applied, the next ordinary request refuses without a reconnect or a registry
read. A registry signs no member statement for an ID under a revoked
ancestor.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid_service.id_tree_gate import wire_time

from cross_issuer_stack import (
    ID_DOMAIN,
    ID_ORIGIN,
    TEAM_ORIGIN,
    _path_signed,
    cross_issuer_stack,
)
from test_cross_issuer_standing_http import redis_url  # noqa: F401
from test_id_chain_request_auth import (
    VECTORS,
    _fixture_signer,
    _signed_fixture_certificate,
)

__all__ = ["redis_url"]

ALICE = VECTORS["keys"]["alice"]
AGENT = VECTORS["keys"]["global_agent"]
BOB = VECTORS["keys"]["bob"]
BOB_AGENT = VECTORS["keys"]["bob_agent"]


@pytest_asyncio.fixture
async def stack(shared_test_pool, redis_url, monkeypatch):  # noqa: F811
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://unused/test")
    monkeypatch.setenv(
        "AWID_SERVICE_TOKEN", "cross-issuer-tests-disposable-service-token"
    )
    async with cross_issuer_stack(shared_test_pool, redis_url) as env:
        yield env


async def _head(stack, did_aw):
    return await stack.id_registry.db.fetch_value(
        "SELECT certificate_id FROM {{tables.id_certificates}} "
        "WHERE id = $1 AND superseded_at IS NULL",
        did_aw,
    )


async def _admitted(stack, member):
    """Connect ``member`` with its ID statement and complete one ordinary request."""
    id_statement = await stack.id_statement(member)
    await stack.follow(ID_ORIGIN, id_statement)
    connected = await stack.connect(member, standing=[id_statement])
    assert connected.status_code == 200, connected.text
    team = await stack.team_statement(member)
    identity = await stack.id_statement(member)
    await stack.follow(TEAM_ORIGIN, team)
    await stack.follow(ID_ORIGIN, identity)
    admitted = await stack.get_team(member, [team, identity])
    assert admitted.status_code == 200, admitted.text
    return [team, identity]


async def _human_with_agent(stack):
    """A human at ID_ORIGIN and a registered agent under it, a team member at TEAM_ORIGIN."""
    for key in (ALICE, AGENT):
        registered = await stack.id_client.register_did(
            key["did_key"], bytes.fromhex(key["seed_hex"])
        )
        assert registered.did_aw == key["did_aw"]
    human = _signed_fixture_certificate(
        "alice",
        domain=ID_DOMAIN,
        identity=ALICE["did_aw"],
        parent={"kind": "namespace", "id": ID_DOMAIN},
        issuer="root",
    )
    await stack.id_client.register_id_certificate(
        {"v": 1, "type": "aweb.id-chain", "certificates": [human]},
        signer=_fixture_signer("alice"),
        expected_head=None,
        invitation_id=None,
    )
    agent = _signed_fixture_certificate(
        "global-agent",
        domain=ID_DOMAIN,
        identity=AGENT["did_aw"],
        parent={"kind": "identity", "id": ALICE["did_aw"]},
        issuer="alice",
    )
    chain = {"v": 1, "type": "aweb.id-chain", "certificates": [human, agent]}
    await stack.id_client.register_id_certificate(
        chain,
        signer=_fixture_signer("global_agent"),
        expected_head=None,
        invitation_id=None,
    )
    member = await stack._team_certificate(
        bytes.fromhex(AGENT["seed_hex"]),
        AGENT["did_key"],
        "agent",
        did_aw=AGENT["did_aw"],
        address="",
    )
    member.id_chain = chain
    return member


async def _register(stack, key, template, *, parent, issuer, chain):
    registered = await stack.id_client.register_did(
        key["did_key"], bytes.fromhex(key["seed_hex"])
    )
    assert registered.did_aw == key["did_aw"]
    certificate = _signed_fixture_certificate(
        template,
        domain=ID_DOMAIN,
        identity=key["did_aw"],
        parent=parent,
        issuer=issuer,
    )
    chain = {"v": 1, "type": "aweb.id-chain", "certificates": [*chain, certificate]}
    signer = next(name for name, value in VECTORS["keys"].items() if value is key)
    await stack.id_client.register_id_certificate(
        chain,
        signer=_fixture_signer(signer),
        expected_head=None,
        invitation_id=None,
    )
    stack.clock.advance(timedelta(minutes=1))
    return chain


async def _member(stack, key, alias, chain):
    member = await stack._team_certificate(
        bytes.fromhex(key["seed_hex"]),
        key["did_key"],
        alias,
        did_aw=key["did_aw"],
        address="",
    )
    member.id_chain = chain
    return member


async def _inviter_invitee_and_agent(stack):
    """Person A, person B whom A invited, and B's agent: B and the agent are
    members of the team at the other registry."""
    a_chain = await _register(
        stack,
        ALICE,
        "alice",
        parent={"kind": "namespace", "id": ID_DOMAIN},
        issuer="root",
        chain=[],
    )
    b_chain = await _register(
        stack,
        BOB,
        "bob",
        parent={"kind": "identity", "id": ALICE["did_aw"]},
        issuer="alice",
        chain=a_chain["certificates"],
    )
    agent_chain = await _register(
        stack,
        BOB_AGENT,
        "bob-agent",
        parent={"kind": "identity", "id": BOB["did_aw"]},
        issuer="bob",
        chain=b_chain["certificates"],
    )
    invitee = await _member(stack, BOB, "bob", b_chain)
    agent = await _member(stack, BOB_AGENT, "bob-agent", agent_chain)
    return invitee, agent


async def _registered_at(stack, did_aw):
    return await stack.id_registry.db.fetch_value(
        "SELECT registered_at FROM {{tables.id_certificates}} "
        "WHERE id = $1 AND superseded_at IS NULL",
        did_aw,
    )


async def _before_invitee(stack):
    """A cutoff after A's registration and before B's."""
    a = await _registered_at(stack, ALICE["did_aw"])
    b = await _registered_at(stack, BOB["did_aw"])
    return wire_time(a + (b - a) / 2)


async def _revoke_inviter(stack, effective_from=None):
    await stack.id_client.revoke_id_certificate(
        ID_DOMAIN,
        ALICE["did_aw"],
        signer=_fixture_signer("root"),
        expected_head=await _head(stack, ALICE["did_aw"]),
        effective_from=effective_from,
    )


async def _full_standing(stack, member):
    path = f"/v1/did/{member.did_aw}/full"
    response = await stack.id_http.get(
        path, headers=_path_signed(member.seed, member.did_key, path)
    )
    assert response.status_code == 200, response.text
    return response.json().get("standing")


def _code(response):
    return response.json()["detail"]["code"]


@pytest.mark.asyncio
async def test_revoking_an_id_denies_its_next_ordinary_request(stack):
    member = await stack.global_member("gina")
    standing = await _admitted(stack, member)

    await stack.id_client.revoke_id_certificate(
        ID_DOMAIN,
        member.did_aw,
        signer=lambda payload: (member.did_key, _sign(member.seed, payload)),
        expected_head=await _head(stack, member.did_aw),
    )
    await stack.sync()

    response = await stack.get_team(member, standing)
    assert response.status_code == 403, response.text
    assert _code(response) == "standing_denied"


@pytest.mark.asyncio
async def test_revoking_a_parent_denies_each_descendants_next_ordinary_request(
    stack,
):
    member = await _human_with_agent(stack)
    standing = await _admitted(stack, member)

    await stack.id_client.revoke_id_certificate(
        ID_DOMAIN,
        ALICE["did_aw"],
        signer=_fixture_signer("root"),
        expected_head=await _head(stack, ALICE["did_aw"]),
    )
    await stack.sync()

    response = await stack.get_team(member, standing)
    assert response.status_code == 403, response.text
    assert _code(response) == "standing_denied"


@pytest.mark.asyncio
async def test_no_member_statement_is_signed_under_a_revoked_ancestor(stack):
    member = await _human_with_agent(stack)
    assert await _full_standing(stack, member) is not None

    await stack.id_client.revoke_id_certificate(
        ID_DOMAIN,
        ALICE["did_aw"],
        signer=_fixture_signer("root"),
        expected_head=await _head(stack, ALICE["did_aw"]),
    )

    assert await _full_standing(stack, member) is None


@pytest.mark.asyncio
async def test_revoking_an_inviter_leaves_an_earlier_invitee_and_its_agent_standing(
    stack,
):
    invitee, agent = await _inviter_invitee_and_agent(stack)
    standing = {
        member.alias: await _admitted(stack, member) for member in (invitee, agent)
    }

    await _revoke_inviter(stack)
    await stack.sync()

    for member in (invitee, agent):
        response = await stack.get_team(member, standing[member.alias])
        assert response.status_code == 200, (member.alias, response.text)
        assert await _full_standing(stack, member) is not None, member.alias


@pytest.mark.asyncio
async def test_a_root_cutoff_before_an_invitees_registration_ends_it_and_its_agent(
    stack,
):
    invitee, agent = await _inviter_invitee_and_agent(stack)
    standing = {
        member.alias: await _admitted(stack, member) for member in (invitee, agent)
    }

    await _revoke_inviter(stack, await _before_invitee(stack))
    await stack.sync()

    for member in (invitee, agent):
        response = await stack.get_team(member, standing[member.alias])
        assert response.status_code == 403, (member.alias, response.text)
        assert _code(response) == "standing_denied"
        assert await _full_standing(stack, member) is None, member.alias


@pytest.mark.asyncio
async def test_moving_a_cutoff_earlier_past_an_invitees_registration_ends_it(stack):
    invitee, agent = await _inviter_invitee_and_agent(stack)
    standing = {
        member.alias: await _admitted(stack, member) for member in (invitee, agent)
    }
    await _revoke_inviter(stack)
    await stack.sync()
    assert (await stack.get_team(invitee, standing["bob"])).status_code == 200

    await _revoke_inviter(stack, await _before_invitee(stack))
    await stack.sync()

    for member in (invitee, agent):
        response = await stack.get_team(member, standing[member.alias])
        assert response.status_code == 403, (member.alias, response.text)
        assert _code(response) == "standing_denied"


def _sign(seed: bytes, payload: bytes) -> bytes:
    return SigningKey(seed).sign(payload).signature
