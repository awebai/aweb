"""The anonymous namespace listing leaves persons out (aweb-adbs).

A person's address is theirs to share: resolving a name someone was given
is sharing, enumerating the namespace is publishing. Real routes and
PostgreSQL; the person is a human ID registered through the ID tree.
"""

from __future__ import annotations

import pytest

from conftest import build_signed_headers
from id_tree_support import DOMAIN, Tree, did_aw, did_key, seed


async def _address(tree, name: str, owner: str) -> None:
    resp = await tree.client.post(
        f"/v1/namespaces/{DOMAIN}/addresses",
        json={
            "name": name,
            "did_aw": did_aw(owner),
            "current_did_key": did_key(owner),
        },
        headers=build_signed_headers(
            seed("root"),
            did_key("root"),
            domain=DOMAIN,
            operation="register_address",
            name=name,
        ),
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_anonymous_listing_leaves_out_persons(clocked_client, manual_clock):
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    for key_name in ("alice", "global_agent"):
        await tree.did(key_name)
    # alice is a registered human ID; global-agent is an agent under her.
    await tree.enroll("alice", "global-agent")
    await _address(tree, "alice", "alice")
    await _address(tree, "helper", "global_agent")

    listed = await tree.client.get(f"/v1/namespaces/{DOMAIN}/addresses")
    assert listed.status_code == 200, listed.text
    assert [a["name"] for a in listed.json()["addresses"]] == ["helper"]

    # The exact name she gave someone still resolves.
    resolved = await tree.client.get(f"/v1/namespaces/{DOMAIN}/addresses/alice")
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["did_aw"] == did_aw("alice")
