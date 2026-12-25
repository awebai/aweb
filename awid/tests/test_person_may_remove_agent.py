"""May this person remove this agent, past a computer they have ended?

The trees are registered, revoked and read back through the real registry.
alice is the person; the computer is her registered agent; under it stand a
registered agent and a local seat, which has only its own key.
"""

from __future__ import annotations

import copy

import pytest
import pytest_asyncio

from awid.id_certificates import (
    AgentRemoval,
    IDChainEvidence,
    id_certificate_id,
    person_may_remove_agent,
    status_request,
    verify_id_chain,
)
from id_tree_support import (
    DOMAIN,
    Tree,
    certificate,
    did_aw,
    did_key,
    sign,
)

COMPUTER, AGENT, SEAT = "depth1", "depth2", "seat"


def _agent(key_name, parent, *, issuer=None, local=False):
    fields = {
        "v": 1,
        "type": "aweb.id-certificate",
        "id": did_key(key_name) if local else did_aw(key_name),
        "domain": DOMAIN,
        "parent": {"kind": "identity", "id": did_aw(parent)},
        "kind": "agent",
        "issuer_key": did_key(issuer or parent),
        "issued_at": "2026-10-26T00:00:00Z",
    }
    return sign(fields, issuer or parent)


ALICE = certificate("alice")
COMPUTER_CERTIFICATE = _agent(COMPUTER, "alice")
CHAINS = {
    AGENT: [ALICE, COMPUTER_CERTIFICATE, _agent(AGENT, COMPUTER)],
    SEAT: [ALICE, COMPUTER_CERTIFICATE, _agent(SEAT, COMPUTER, local=True)],
}


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    for key_name in ("alice", "other_human", COMPUTER, AGENT):
        await tree.did(key_name)
    await tree.enroll("alice")
    await tree.enroll("other-human")
    for chain in (CHAINS[AGENT][:2], CHAINS[AGENT]):
        registered = await tree.register(chain)
        assert registered.status_code == 200, registered.text
    return tree


async def _end(tree, key_name):
    """Revoke ``key_name`` by its parent, or a person by themselves."""
    actor, current = {
        "alice": ("alice", ALICE),
        COMPUTER: ("alice", COMPUTER_CERTIFICATE),
        AGENT: (COMPUTER, CHAINS[AGENT][-1]),
    }[key_name]
    ended = await tree.revoke(
        actor, key_name, expected_head=id_certificate_id(current["certificate"])
    )
    assert ended.status_code == 200, ended.text


def _bundle(chain):
    return {"v": 1, "type": "aweb.id-chain", "certificates": copy.deepcopy(chain)}


def _subject(key_name, *, key=None):
    did = did_key(key or key_name)
    return {"id": did if key_name == SEAT else did_aw(key_name), "did_key": did}


async def _evidence(tree, bundle, subject):
    status = await tree.client.post(
        "/v1/id-certificates/status", json=status_request(bundle, subject)
    )
    assert status.status_code == 200, status.text
    authority = {
        "domain": DOMAIN,
        "dns_name": f"_awid.{DOMAIN}",
        "inherited": False,
        "controller_key": did_key("root"),
    }
    return IDChainEvidence(status.json(), authority, 0)


async def _ask(tree, agent, *, person="alice", chain=None, subject=None):
    bundle = _bundle(chain or CHAINS[agent])
    subject = subject or _subject(agent)
    evidence = await _evidence(tree, bundle, subject)
    return person_may_remove_agent(
        did_aw(person), bundle, subject=subject, evidence=evidence, domain=DOMAIN
    )


@pytest.mark.parametrize(
    "agent, ended",
    [
        (AGENT, []),
        (AGENT, [COMPUTER]),
        (AGENT, [AGENT]),
        (AGENT, [AGENT, COMPUTER]),
        (SEAT, []),
        (SEAT, [COMPUTER]),
    ],
    ids=lambda value: value if isinstance(value, str) else "+".join(value) or "none",
)
@pytest.mark.asyncio
async def test_a_person_may_remove_their_agent_whatever_has_ended_below_them(
    tree, agent, ended
):
    for key_name in ended:
        await _end(tree, key_name)

    assert await _ask(tree, agent) == AgentRemoval(
        "allowed", "verified", did_aw("alice"), tuple(did_aw(name) for name in ended)
    )

    # The same reading still gives such an agent no authority.
    bundle, subject = _bundle(CHAINS[agent]), _subject(agent)
    evidence = await _evidence(tree, bundle, subject)
    acts = verify_id_chain(bundle, subject=subject, evidence=evidence, domain=DOMAIN)
    assert acts["reason"] == ("revoked" if ended else "verified")


@pytest.mark.parametrize("agent", [AGENT, SEAT])
@pytest.mark.asyncio
async def test_an_ended_person_removes_nothing(tree, agent):
    await _end(tree, COMPUTER)
    await _end(tree, "alice")

    assert await _ask(tree, agent) == AgentRemoval("refused", "revoked")


@pytest.mark.asyncio
async def test_another_person_does_not_remove_it(tree):
    await _end(tree, COMPUTER)

    refused = await _ask(tree, SEAT, person="other_human")

    assert refused == AgentRemoval("refused", "not_the_persons_agent")


@pytest.mark.asyncio
async def test_a_person_is_not_an_agent_to_remove(tree):
    refused = await _ask(tree, "alice", chain=[ALICE], subject=_subject("alice"))

    assert refused == AgentRemoval("refused", "not_an_agent")


@pytest.mark.asyncio
async def test_a_wrong_signature_above_an_ended_link_is_refused(tree):
    await _end(tree, AGENT)
    chain = copy.deepcopy(CHAINS[AGENT])
    # The computer's certificate as alice registered it, signed by someone else.
    chain[1] = sign(chain[1]["certificate"], "other_human")

    subject = _subject(AGENT)
    evidence = await _evidence(tree, _bundle(CHAINS[AGENT]), subject)

    refused = person_may_remove_agent(
        did_aw("alice"),
        _bundle(chain),
        subject=subject,
        evidence=evidence,
        domain=DOMAIN,
    )

    assert refused == AgentRemoval("refused", "invalid_signature")


@pytest.mark.asyncio
async def test_an_unregistered_certificate_below_an_ended_one_is_refused(tree):
    await _end(tree, COMPUTER)
    await tree.did("depth3")
    chain = [ALICE, COMPUTER_CERTIFICATE, _agent("depth3", COMPUTER)]

    refused = await _ask(tree, "depth3", chain=chain, subject=_subject("depth3"))

    assert refused == AgentRemoval("refused", "unregistered_identity")


@pytest.mark.parametrize("unread", ["no evidence", "an identity", "too old"])
@pytest.mark.asyncio
async def test_what_could_not_be_read_is_unavailable(tree, unread):
    await _end(tree, COMPUTER)
    bundle, subject = _bundle(CHAINS[SEAT]), _subject(SEAT)
    evidence = await _evidence(tree, bundle, subject)
    if unread == "no evidence":
        evidence = None
    elif unread == "an identity":
        evidence.status["identities"].pop()
    else:
        evidence = IDChainEvidence(evidence.status, evidence.namespace_authority, 61)

    answer = person_may_remove_agent(
        did_aw("alice"), bundle, subject=subject, evidence=evidence, domain=DOMAIN
    )

    assert answer.outcome == "unavailable"
    assert (answer.person_id, answer.ended_ids) == (None, ())


@pytest.mark.asyncio
async def test_an_agent_with_no_chain_shows_no_person(tree):
    answer = person_may_remove_agent(
        did_aw("alice"), None, subject=_subject(SEAT), evidence=None, domain=DOMAIN
    )

    assert answer == AgentRemoval("refused", "legacy_no_chain")


@pytest.mark.asyncio
async def test_a_key_changed_since_is_not_an_ended_link(tree):
    # The computer changed its key and never signed its seat again.
    await tree.rotate_did(COMPUTER, "depth4")
    await _end(tree, COMPUTER)

    assert await _ask(tree, SEAT) == AgentRemoval("refused", "stale_issuer_key")
