"""What a domain's current root reads after a theft, and what its key cannot delete.

A stolen key made IDs, addresses and teams that the public lists leave out.
The current root lists all of them, newest first by the registry's own times;
nobody else does. The key alone does not delete the domain while its DNS
record stands (docs/awid-sot.md, docs/id-certificates.md). Real routes and
PostgreSQL.
"""

from __future__ import annotations

import copy
import json
from urllib.parse import urlencode

import pytest
import pytest_asyncio

from awid.dns_verify import DnsLookupError, DnsVerificationError
from conftest import build_signed_headers
from id_tree_support import (
    DOMAIN,
    Tree,
    at,
    certificate,
    certificate_id,
    covering_headers,
    did_aw,
    did_key,
    seed,
    sign,
)

LIST = "/v1/id-certificates/list"
NAMESPACE = f"/v1/namespaces/{DOMAIN}"


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    """alice and other-human are people of the domain; bob is alice's guest,
    and global-agent is an agent that moved from alice to bob."""
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    for key_name in ("alice", "other_human", "bob", "global_agent"):
        await tree.did(key_name)
    await tree.enroll("alice", when=at("2026-10-26T00:01:00Z"))
    await tree.enroll("other-human", when=at("2026-10-26T00:02:00Z"))
    await tree.enroll("alice", "bob", when=at("2026-10-26T00:03:00Z"))
    await tree.enroll("alice", "global-agent", when=at("2026-10-26T00:04:00Z"))
    moved = copy.deepcopy(certificate("global-agent")["certificate"])
    moved.update(
        parent={"kind": "identity", "id": did_aw("bob")},
        issuer_key=did_key("bob"),
        issued_at="2026-10-26T00:00:00Z",
    )
    answer = await tree.register(
        [certificate("alice"), certificate("bob"), sign(moved, "bob")],
        expected_head=certificate_id("global-agent"),
        when=at("2026-10-26T00:05:00Z"),
    )
    assert answer.status_code == 200, answer.text
    return tree


async def _list(tree, *, signer="root", domain=DOMAIN, **asked):
    body = json.dumps(
        {"v": 1, "domain": domain, "order": "registered", "limit": None, "cursor": None}
        | asked
    ).encode()
    headers = covering_headers(
        signer,
        method="POST",
        path=LIST,
        body=body,
        domain=domain,
        operation="list_id_certificates",
    )
    return await tree.client.post(LIST, content=body, headers=headers)


async def _pages(tree, order):
    """Every row of ``order``, read one to a page."""
    rows, cursor = [], None
    while True:
        answer = await _list(tree, order=order, limit=1, cursor=cursor)
        assert answer.status_code == 200, answer.text
        page = answer.json()
        assert len(page["certificates"]) <= 1
        rows += page["certificates"]
        cursor = page["next_cursor"]
        if cursor is None:
            return rows


async def _complete(tree, kind, *, signer="root", **query):
    path = f"{NAMESPACE}/{kind}?" + urlencode({"complete": "true", **query})
    operation = {"addresses": "read_addresses", "teams": "read_team"}[kind]
    headers = covering_headers(
        signer, method="GET", path=path, body=b"", domain=DOMAIN, operation=operation
    )
    return await tree.client.get(path, headers=headers)


@pytest.mark.asyncio
async def test_the_root_lists_every_id_newest_first(tree):
    whole = await _list(tree)
    assert whole.status_code == 200, whole.text
    rows = whole.json()["certificates"]
    assert whole.json()["next_cursor"] is None
    assert [(row["id"], row["registered_at"][11:19]) for row in rows] == [
        (did_aw("global_agent"), "00:05:00"),
        (did_aw("global_agent"), "00:04:00"),
        (did_aw("bob"), "00:03:00"),
        (did_aw("other_human"), "00:02:00"),
        (did_aw("alice"), "00:01:00"),
    ]
    # The move shows, with where the ID was before, and at the registry's
    # time: its new certificate claims to be older than all the others.
    assert [row["parent"]["id"] for row in rows[:2]] == [did_aw("bob"), did_aw("alice")]
    assert rows[0]["superseded_at"] is None
    assert rows[1]["superseded_at"] == rows[0]["registered_at"]
    assert rows[4] == {
        "certificate_id": certificate_id("alice"),
        "id": did_aw("alice"),
        "kind": "human",
        "parent": {"kind": "namespace", "id": DOMAIN},
        "issuer_key": did_key("root"),
        "registered_at": "2026-10-26T00:01:00.000000Z",
        "superseded_at": None,
        "revocation": None,
    }
    assert await _pages(tree, "registered") == rows


@pytest.mark.asyncio
async def test_the_root_lists_revoked_ids_by_their_revocation(tree):
    assert await _pages(tree, "revoked") == []
    for name, cutoff, when in (
        ("alice", None, "2026-10-26T00:06:00Z"),
        ("other_human", "1970-01-01T00:00:00.000000Z", "2026-10-26T00:07:00Z"),
    ):
        answer = await tree.revoke(
            "root",
            name,
            expected_head=certificate_id(name.replace("_", "-")),
            effective_from=cutoff,
            when=at(when),
        )
        assert answer.status_code == 200, answer.text

    rows = await _pages(tree, "revoked")
    assert [(row["id"], row["revocation"]) for row in rows] == [
        (
            did_aw("other_human"),
            {
                "revoked_at": "2026-10-26T00:07:00.000000Z",
                "effective_from": "1970-01-01T00:00:00.000000Z",
                "revoked_by": did_key("root"),
            },
        ),
        (
            did_aw("alice"),
            {
                "revoked_at": "2026-10-26T00:06:00.000000Z",
                "effective_from": "2026-10-26T00:06:00.000000Z",
                "revoked_by": did_key("root"),
            },
        ),
    ]


async def _people(tree, name, **asked):
    answer = await _list(tree, order="people", parent=did_aw(name), **asked)
    assert answer.status_code == 200, answer.text
    return answer.json()


@pytest.mark.asyncio
async def test_the_root_lists_the_people_an_id_gave_an_id_to(tree):
    """They outlast it: alice is revoked, and bob, whom alice made, is not."""
    moved = copy.deepcopy(certificate("other-human")["certificate"])
    moved.update(
        parent={"kind": "identity", "id": did_aw("bob")},
        issuer_key=did_key("bob"),
        issued_at="2026-10-26T00:00:00Z",
    )
    answer = await tree.register(
        [certificate("alice"), certificate("bob"), sign(moved, "bob")],
        expected_head=certificate_id("other-human"),
        when=at("2026-10-26T00:06:00Z"),
    )
    assert answer.status_code == 200, answer.text

    # Neither global-agent, whom alice made and bob has, nor other-human,
    # who is bob's: asking again for bob finds that one.
    under_alice = await _people(tree, "alice")
    assert [row["id"] for row in under_alice["certificates"]] == [did_aw("bob")]
    assert under_alice["next_cursor"] is None
    under_bob = await _people(tree, "bob")
    assert [row["id"] for row in under_bob["certificates"]] == [did_aw("other_human")]
    assert (await _people(tree, "other_human"))["certificates"] == []

    answer = await tree.revoke(
        "root",
        "alice",
        expected_head=certificate_id("alice"),
        effective_from=None,
        when=at("2026-10-26T00:07:00Z"),
    )
    assert answer.status_code == 200, answer.text
    assert await _people(tree, "alice") == under_alice
    assert under_alice["certificates"][0]["revocation"] is None

    refused = await _list(tree, order="people", parent=did_aw("alice"), signer="alice")
    assert refused.status_code == 403, refused.text


@pytest.mark.asyncio
async def test_the_people_an_id_made_are_read_in_pages(tree):
    moved = copy.deepcopy(certificate("other-human")["certificate"])
    moved.update(
        parent={"kind": "identity", "id": did_aw("alice")}, issuer_key=did_key("alice")
    )
    answer = await tree.register(
        [certificate("alice"), sign(moved, "alice")],
        expected_head=certificate_id("other-human"),
        when=at("2026-10-26T00:06:00Z"),
    )
    assert answer.status_code == 200, answer.text
    first = await _people(tree, "alice", limit=1)
    second = await _people(tree, "alice", limit=1, cursor=first["next_cursor"])
    assert second["next_cursor"] is None
    assert [row["id"] for page in (first, second) for row in page["certificates"]] == [
        did_aw("other_human"),
        did_aw("bob"),
    ]


@pytest.mark.asyncio
async def test_a_page_is_continued_only_in_its_own_order(tree):
    page = (await _list(tree, limit=1)).json()
    crossed = await _list(tree, order="revoked", cursor=page["next_cursor"])
    assert crossed.status_code == 400, crossed.text
    for wrong in (
        {"order": "issued"},
        {"limit": 0},
        {"limit": 201},
        {"limit": True},
        {"cursor": "nonsense"},
        {"v": 2},
        {"more": 1},
        {"parent": did_aw("alice")},
        {"order": "people"},
        {"order": "people", "parent": None},
        {"order": "people", "parent": did_key("alice")},
    ):
        answer = await _list(tree, **wrong)
        assert answer.status_code == 400, (wrong, answer.text)


@pytest.mark.asyncio
async def test_the_root_lists_persons_addresses_and_private_teams(tree):
    for name, owner in (("alice", "alice"), ("helper", "global_agent")):
        answer = await tree.client.post(
            f"{NAMESPACE}/addresses",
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
        assert answer.status_code == 200, answer.text
    for name, visibility in (("open", "public"), ("hidden", "private")):
        claims = {"team_did_key": did_key("bob"), "name": name}
        answer = await tree.client.post(
            f"{NAMESPACE}/teams",
            json=claims | {"visibility": visibility},
            headers=build_signed_headers(
                seed("root"),
                did_key("root"),
                domain=DOMAIN,
                operation="create_team",
                **claims,
            ),
        )
        assert answer.status_code == 200, answer.text

    for kind, public, every in (
        ("addresses", ["helper"], ["alice", "helper"]),
        ("teams", ["open"], ["open", "hidden"]),
    ):
        anonymous = (await tree.client.get(f"{NAMESPACE}/{kind}")).json()
        assert [row["name"] for row in anonymous[kind]] == public
        assert "complete" not in anonymous

        whole = await _complete(tree, kind)
        assert whole.status_code == 200, whole.text
        assert whole.json()["complete"] is True
        assert [row["name"] for row in whole.json()[kind]] == every

        first = (await _complete(tree, kind, limit=1)).json()
        rest = (await _complete(tree, kind, cursor=first["next_cursor"])).json()
        assert [row["name"] for row in first[kind] + rest[kind]] == every

        assert (
            await tree.client.get(f"{NAMESPACE}/{kind}?complete=true")
        ).status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("read", ["ids", "addresses", "teams"])
async def test_only_the_current_root_reads_the_lists(tree, read):
    async def ask(signer="root"):
        if read == "ids":
            return await _list(tree, signer=signer)
        return await _complete(tree, read, signer=signer)

    def refused(answer, status, code):
        assert (answer.status_code, answer.json()["detail"]["code"]) == (status, code)

    assert (await ask()).status_code == 200
    refused(await ask("alice"), 403, "controller_required")

    # The owner has put a new key in DNS: the stolen one reads nothing, and
    # neither does the new one before the registry has it.
    tree.exact_dns("root_rotated")
    refused(await ask(), 503, "evidence_unavailable")
    refused(await ask("root_rotated"), 403, "controller_required")
    await tree.replace_root("root_rotated")
    refused(await ask(), 403, "controller_required")
    assert (await ask("root_rotated")).status_code == 200

    tree.dns_fails(DnsLookupError("timeout"))
    refused(await ask("root_rotated"), 503, "dns_unavailable")


@pytest.mark.asyncio
@pytest.mark.parametrize("order", ["registered", "revoked"])
async def test_a_page_of_ids_is_read_from_an_index(tree, awid_db_infra, order):
    from awid_service.id_listing import ORDERS

    db = awid_db_infra.get_manager("aweb")
    async with db.transaction() as tx:
        # A small table is always scanned; without the choice, a query that
        # the index cannot answer in order still sorts.
        await tx.execute("SET LOCAL enable_seqscan = off")
        await tx.execute("SET LOCAL enable_bitmapscan = off")
        plan = await tx.fetch_value(  # nonliteral-call: EXPLAIN the listing's own query
            "EXPLAIN (FORMAT JSON) " + ORDERS[order][2], DOMAIN, None, None, 51
        )
    index = {
        "registered": "idx_id_certificates_domain_registered",
        "revoked": "idx_id_identities_domain_revoked",
    }[order]
    assert index in str(plan)
    assert '"Sort"' not in str(plan)


async def _stands(tree) -> bool:
    return (await tree.client.get(NAMESPACE)).status_code == 200


@pytest.mark.asyncio
async def test_a_domain_is_not_deleted_while_its_dns_record_stands(tree):
    async def refused(status, code):
        answer = await tree.delete_namespace()
        assert (answer.status_code, answer.json()["detail"]["code"]) == (status, code)
        assert await _stands(tree)
        return answer.json()["detail"]["message"]

    # The record names the key that asks, as it does for a thief.
    message = await refused(409, "dns_record_present")
    assert f"_awid.{DOMAIN}" in message and "remove that record" in message
    # The owner has just put a new key there, and the registry has not read it.
    tree.exact_dns("root_rotated")
    await refused(409, "dns_record_present")
    # Somebody broke the record.
    tree.dns_fails(DnsVerificationError("Multiple awid TXT records found"))
    await refused(409, "dns_record_present")
    tree.dns_fails(DnsLookupError("timeout"))
    await refused(503, "dns_unavailable")

    # Another key is told that it is not the controller, whatever DNS says.
    assert (await tree.delete_namespace("alice")).status_code == 403

    tree.no_dns_record()
    assert (await tree.delete_namespace()).status_code == 200
    assert not await _stands(tree)


@pytest.mark.asyncio
async def test_a_domain_under_a_parents_record_is_deleted_as_before(tree):
    tree.dns("root", inherited=True)
    assert (await tree.delete_namespace()).status_code == 200
    assert not await _stands(tree)
