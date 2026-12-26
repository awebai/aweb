"""A person finds their own agents, by the computer they came through (aweb-aemf)."""

from __future__ import annotations

import pytest
from awid.did import did_from_public_key
from awid.id_certificates import encode_id_chain_header
from cross_issuer_stack import AWEB_ORIGIN, ID_DOMAIN, ID_ORIGIN
from nacl.signing import SigningKey
from request_signing import signed_request_headers
from test_cross_issuer_standing_http import redis_url  # noqa: F401
from test_id_chain_request_auth import _signed_fixture_certificate
from test_id_revocation_reaches_feed import (
    AGENT,
    ALICE,
    BOB,
    _human_with_agent,
    stack,
)
from test_id_revocation_reaches_same_registry_team import _team_at_the_id_registry

from aweb.answering_person import nearest_machine

__all__ = ["redis_url", "stack"]

COMPUTER = AGENT


async def _seat(stack, computer, alias, *, chain=True):
    """An unregistered agent that ``computer`` started, connected to the team."""
    key = SigningKey.generate()
    did_key = did_from_public_key(bytes(key.verify_key))
    seat = _signed_fixture_certificate(
        "child-of-global",
        domain=ID_DOMAIN,
        identity=did_key,
        parent={"kind": "identity", "id": computer.did_aw},
        issuer="global_agent",
    )
    member = await stack._team_certificate(
        bytes(key), did_key, alias, did_aw="", address=""
    )
    certificates = [*computer.id_chain["certificates"], seat]
    member.id_chain = {"v": 1, "type": "aweb.id-chain", "certificates": certificates}
    connected = await stack.connect(member, chain=chain)
    assert connected.status_code == 200, connected.text
    return member


async def _mine(stack, key, query=""):
    path = "/v1/agents/mine" + query
    return await stack.client.get(
        path,
        headers={
            **signed_request_headers(
                bytes.fromhex(key["seed_hex"]),
                key["did_key"],
                audience=AWEB_ORIGIN,
                path=path,
                did_aw=key["did_aw"],
            ),
            "X-AWEB-DID-AW": key["did_aw"],
        },
    )


def _found(answer):
    assert answer.status_code == 200, answer.text
    return {agent["alias"]: agent["computer"] for agent in answer.json()["agents"]}


@pytest.mark.asyncio
async def test_a_person_with_no_certificate_of_the_team_finds_their_computers_agents(
    stack,
):
    computer = await _human_with_agent(stack)
    assert (await stack.connect(computer, chain=True)).status_code == 200
    seat = await _seat(stack, computer, "seat")
    await _seat(stack, computer, "silent-about-it", chain=False)

    everything = await _mine(stack, ALICE)

    # The one that showed no chain is not known to be hers, and is not guessed.
    through = COMPUTER["did_aw"]
    assert _found(everything) == {"agent": None, "seat": through}
    [row] = [a for a in everything.json()["agents"] if a["alias"] == "seat"]
    assert (row["team_id"], row["certificate_id"], row["did_key"]) == (
        stack.team_id,
        seat.certificate_id,
        seat.did_key,
    )


@pytest.mark.asyncio
async def test_nobody_reads_another_persons_agents(stack):
    computer = await _human_with_agent(stack)
    await _seat(stack, computer, "seat")
    await stack.id_client.register_did(BOB["did_key"], bytes.fromhex(BOB["seed_hex"]))

    assert _found(await _mine(stack, BOB)) == {}
    unnamed = await stack.client.get(
        "/v1/agents/mine",
        headers=signed_request_headers(
            bytes.fromhex(ALICE["seed_hex"]),
            ALICE["did_key"],
            audience=AWEB_ORIGIN,
            path="/v1/agents/mine",
        ),
    )
    assert unnamed.status_code == 403, unnamed.text
    claimed = await _mine(stack, {**BOB, "did_aw": ALICE["did_aw"]})
    assert claimed.status_code == 401, claimed.text


@pytest.mark.asyncio
async def test_an_agent_that_returns_without_its_chain_is_still_found(stack):
    """It is the very agent that whoever has the computer would run."""
    computer = await _human_with_agent(stack)
    seat = await _seat(stack, computer, "seat")

    assert (await stack.connect(seat)).status_code == 200

    assert _found(await _mine(stack, ALICE)) == {"seat": COMPUTER["did_aw"]}


@pytest.mark.asyncio
async def test_an_agent_moved_off_the_computer_leaves_its_list(stack):
    """Its next request shows the new chain; it need not connect again."""
    stack = await _team_at_the_id_registry(stack)
    computer = await _human_with_agent(stack)
    seat = await _seat(stack, computer, "seat")
    person = computer.id_chain["certificates"][0]
    moved = _signed_fixture_certificate(
        "coordinator",
        domain=ID_DOMAIN,
        identity=seat.did_key,
        parent={"kind": "identity", "id": ALICE["did_aw"]},
        issuer="alice",
    )
    chain = {"v": 1, "type": "aweb.id-chain", "certificates": [person, moved]}

    team = await stack.team_statement(seat)
    await stack.follow(ID_ORIGIN, team)
    asked = await stack.client.get(
        "/v1/team",
        headers={
            **stack.headers(seat, method="GET", path="/v1/team", standing=[team]),
            "X-AWID-ID-Chain": encode_id_chain_header(chain),
        },
    )

    assert asked.status_code == 200, asked.text
    assert _found(await _mine(stack, ALICE)) == {"seat": None}


@pytest.mark.asyncio
async def test_the_pages_hold_every_agent_once(stack):
    computer = await _human_with_agent(stack)
    names = {f"seat-{n}" for n in range(5)}
    for name in sorted(names):
        await _seat(stack, computer, name)

    found, query = [], "?limit=2"
    while True:
        page = await _mine(stack, ALICE, query)
        found += _found(page)
        if not page.json()["has_more"]:
            break
        query = f"?limit=2&cursor={page.json()['next_cursor']}"

    assert sorted(found) == sorted(names)


def _chain(*ids):
    return {
        "certificates": [{"certificate": {"id": i, "domain": f"{i}.test"}} for i in ids]
    }


def test_the_computer_is_the_id_directly_under_the_person():
    chain = _chain("inviter", "person", "computer", "agent", "its-agent")
    computer = ("computer", "computer.test")

    assert nearest_machine(chain, human_did_aw="person") == computer
    # What the person issued themselves came through no computer.
    assert nearest_machine(_chain("person", "own"), human_did_aw="person") is None
    assert nearest_machine(_chain("other", "a", "b"), human_did_aw="person") is None
    assert nearest_machine(chain, human_did_aw=None) is None
    assert nearest_machine(None, human_did_aw="person") is None
