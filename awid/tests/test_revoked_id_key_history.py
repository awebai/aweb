"""A revoked ID's key history is closed: it does not rotate again."""

from __future__ import annotations

import pytest
import pytest_asyncio

from awid.id_certificates import IDChainEvidence, status_request, verify_id_chain
from id_tree_support import (
    DOMAIN,
    Tree,
    certificate,
    certificate_id,
    did_aw,
    did_key,
    seed,
)
from identity_support import request_rotation
from rotation_race_harness import paused_revocation


@pytest.fixture
def awid_db_infra(cloned_awid_db_infra):
    return cloned_awid_db_infra


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    await tree.did("alice")
    await tree.enroll("alice")
    return tree


async def _revoke(tree):
    return await tree.revoke("root", "alice", expected_head=certificate_id("alice"))


async def _rotate(tree):
    return await request_rotation(
        tree.client,
        seed("alice"),
        did_aw("alice"),
        did_key("alice"),
        did_key("alice_rotated"),
    )


async def _key_and_log(tree):
    key = await tree.client.get(f"/v1/did/{did_aw('alice')}/key")
    log = await tree.client.get(f"/v1/did/{did_aw('alice')}/log")
    return key.json()["current_did_key"], [entry["seq"] for entry in log.json()]


@pytest.mark.asyncio
async def test_a_revoked_id_does_not_rotate(tree):
    revoked = await _revoke(tree)
    assert revoked.status_code == 200, revoked.text

    refused = await _rotate(tree)

    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "identity_revoked"
    assert await _key_and_log(tree) == (did_key("alice"), [1])


@pytest.mark.asyncio
async def test_a_rotation_waiting_behind_the_revocation_is_refused(tree, awid_db_infra):
    db = awid_db_infra.get_manager("aweb")
    async with paused_revocation(
        db, did_aw=did_aw("alice"), revoke=lambda: _revoke(tree)
    ) as barrier:
        pending = await barrier.start_competing(lambda: _rotate(tree))

    assert barrier.rotation.result().status_code == 200, barrier.rotation.result().text
    refused = pending.result()
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "identity_revoked"
    assert await _key_and_log(tree) == (did_key("alice"), [1])


@pytest.mark.asyncio
async def test_nothing_the_revoked_person_writes_unreads_their_agents_revocation(tree):
    """Their local agent keeps reading ``revoked``, never merely unavailable."""
    bundle = {
        "v": 1,
        "type": "aweb.id-chain",
        "certificates": [certificate("alice"), certificate("coordinator")],
    }
    subject = {"id": did_key("coordinator"), "did_key": did_key("coordinator")}

    async def read():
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
        evidence = IDChainEvidence(status.json(), authority, 0)
        result = verify_id_chain(
            bundle, subject=subject, evidence=evidence, domain=DOMAIN
        )
        return result["reason"]

    assert await read() == "verified"
    assert (await _revoke(tree)).status_code == 200
    assert await read() == "revoked"

    writes = [
        await _rotate(tree),
        await tree.register([certificate("alice")]),
        await tree.register(
            [certificate("alice")], expected_head=certificate_id("alice")
        ),
        await tree.revoke("alice", "alice", expected_head=certificate_id("alice")),
    ]

    assert [write.status_code for write in writes[:1]] == [409]
    assert await read() == "revoked"
