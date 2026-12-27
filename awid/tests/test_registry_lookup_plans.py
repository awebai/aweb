"""One identity's look-up costs the same however many the registry has.

A small table is always scanned, so each plan is asked for with that choice
taken away: a query that no index answers still shows its sort or its scan.
"""

import json

import pytest
import pytest_asyncio

from awid.did import generate_keypair
from awid_service import id_status, namespace_epochs, standing_feed
from awid_service.id_tree_gate import IdentityTreeRefusal
from awid_service.routes import did, teams
from id_tree_support import DOMAIN, Tree, did_aw
from test_standing_feed_transactions import _revoke
from test_team_server_rotation import register_certificate

_TEAM = "00000000-0000-0000-0000-000000000001"


@pytest_asyncio.fixture
async def tree(clocked_client, manual_clock):
    """alice is a registered human ID."""
    tree = Tree(clocked_client, manual_clock)
    await tree.root()
    await tree.did("alice")
    await tree.enroll("alice")
    return tree


async def _plan(db, query, *args) -> list[tuple[str | None, dict]]:
    """Each node of the query's plan, with the kind of the node over it."""
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL enable_seqscan = off")
        plan = await tx.fetch_value(  # nonliteral-call: EXPLAIN the service's own query
            "EXPLAIN (FORMAT JSON) " + query, *args
        )
    nodes = []

    def walk(over, node):
        nodes.append((over, node))
        for below in node.get("Plans", ()):
            walk(node["Node Type"], below)

    walk(None, (json.loads(plan) if isinstance(plan, str) else plan)[0]["Plan"])
    return nodes


@pytest.mark.asyncio
async def test_the_latest_event_of_a_domain_is_read_from_the_end_of_an_index(
    awid_db_infra,
):
    nodes = await _plan(
        awid_db_infra.get_manager("aweb"), namespace_epochs.LATEST_DOMAIN_EVENT, DOMAIN
    )
    # Under a Limit, one entry of the index is read; under an Aggregate, all of
    # the domain's.
    read = {
        node["Relation Name"]: (over, node.get("Index Name"))
        for over, node in nodes
        if node.get("Relation Name") in ("id_certificates", "id_identities")
    }
    assert read == {
        "id_certificates": ("Limit", "idx_id_certificates_domain_registered"),
        "id_identities": ("Limit", "idx_id_identities_domain_revoked"),
    }


@pytest.mark.asyncio
async def test_a_new_key_reads_only_the_identitys_own_children(awid_db_infra):
    nodes = await _plan(
        awid_db_infra.get_manager("aweb"),
        did.LATEST_TREE_EVENT_FOR_KEY_HOLDER,
        did_aw("alice"),
    )
    assert "idx_id_certificates_issued" in {node.get("Index Name") for _, node in nodes}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "query, args, index",
    [
        (
            teams._TEAM_LIST_QUERY,
            (DOMAIN, True, None, None, None, 51),
            "idx_teams_domain_created",
        ),
        (
            teams.certificate_list_query(["tc.team_uuid = $1"], 2),
            (_TEAM, 51),
            "idx_team_certificates_team_issued",
        ),
    ],
    ids=["teams", "certificates"],
)
async def test_a_page_of_a_list_is_read_in_its_order(awid_db_infra, query, args, index):
    nodes = await _plan(awid_db_infra.get_manager("aweb"), query, *args)
    kinds = {node["Node Type"] for _, node in nodes}
    assert not kinds & {"Sort", "Incremental Sort"}, nodes
    assert index in {node.get("Index Name") for _, node in nodes}


@pytest.mark.asyncio
async def test_a_history_that_is_too_large_is_refused_unread(
    tree, awid_db_infra, manual_clock, monkeypatch
):
    asked = []
    async with awid_db_infra.get_manager("aweb").transaction() as tx:

        async def read():
            with tx.connection.query_logger(lambda event: asked.append(event.query)):
                return await id_status.read_snapshot(
                    tx, domain=DOMAIN, ids=[did_aw("alice")], clock=manual_clock
                )

        def histories():
            return [query for query in asked if "prev_entry_hash" in query]

        assert (await read())["identities"][0]["id"] == did_aw("alice")
        assert len(histories()) == 1
        asked.clear()
        monkeypatch.setattr(id_status, "MAX_RESPONSE_BYTES", 500)
        with pytest.raises(IdentityTreeRefusal) as refused:
            await read()
    assert (refused.value.code, refused.value.status) == (
        "evidence_unavailable",
        503,
    )
    assert asked and histories() == []


@pytest.mark.asyncio
async def test_an_unchanged_feed_costs_one_statement(controller_app):
    env = controller_app
    certificate_id = (await register_certificate(env))["certificate_id"]
    assert (await _revoke(env, certificate_id)).status_code == 200
    seed, _ = generate_keypair()
    asked = []

    async def read(db, place):
        return await standing_feed.read_marked_range(
            db,
            issuer="https://registry.example",
            signing_key=seed,
            asked=place,
            limit=10,
        )

    first = await read(env.db, None)
    place = standing_feed.FeedPlace(int(first["cut"]), first["mark"])
    assert (place.after, first["cut"]) == (1, "1") and place.mark
    async with env.db.transaction() as tx:
        with tx.connection.query_logger(lambda event: asked.append(event.query)):
            idle = await read(tx, place)
    assert len(asked) == 1, asked
    assert (idle["after"], idle["cut"], idle["handles"]) == ("1", "1", [])
    assert idle["mark"] == place.mark and idle["observed_at"] is not None

    # Another feed's mark at the same place is not this feed's.
    other = await read(env.db, standing_feed.FeedPlace(1, "0" * 32))
    assert (other["after"], len(other["handles"])) == ("0", 1)
