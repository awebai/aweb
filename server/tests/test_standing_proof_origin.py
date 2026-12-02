"""B5(d): a connect's identity snapshot is attributed to the registries that supplied its proofs.

Reusing live identity facts for ordinary standing is allowed only where one
selected registry commits every one of them (docs/awid-sot.md:1398-1411). A
later routing lookup does not establish who supplied an earlier proof
(protocol coordination ec30269d).
"""

# ruff: noqa: F811 -- pytest imports the real shared fixture by name.

from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from awid.did import did_from_public_key
from chat_pair_support import route_pair  # noqa: F401
from messaging_actor_support import RegisteredMessagingActor, admit_messaging_actor
from nacl.signing import SigningKey


def _route(dns, domain, registry_origin):
    dns.records[(f"_awid.{domain}", "TXT")] = [f'"awid=v1;registry={registry_origin}"']


def _on_address_read(registry_app, path, action):
    stack = registry_app.middleware_stack or registry_app.build_middleware_stack()

    async def hook(scope, receive, send):
        if scope.get("type") == "http" and scope.get("path") == path:
            action()
        await stack(scope, receive, send)

    registry_app.middleware_stack = hook


async def _connect_with_address_routed(route_pair, *, read_at, then):
    """Connect gina on the source node with her address domain routed to
    ``read_at`` when her address is read, and to ``then`` afterwards."""
    pair = route_pair
    source, target = pair.source, pair.target
    nodes = {"source": source, "target": target}
    domain = f"origin-{uuid4().hex}.test"
    key = SigningKey.generate()
    did_key = did_from_public_key(bytes(key.verify_key))
    stable = None
    for node in nodes.values():
        controller = await node.registry.ensure_namespace(domain=domain)
        registered = await node.registry_client.register_did(did_key, bytes(key))
        stable = stable or registered.did_aw
        assert registered.did_aw == stable
        await node.registry_client.register_address(
            domain, "gina", stable, controller, current_did_key=did_key
        )
    _route(pair.dns, domain, nodes[read_at].registry_origin)
    reads = []
    address_path = f"/v1/namespaces/{domain}/addresses/gina"

    def flip():
        reads.append(read_at)
        _route(pair.dns, domain, nodes[then].registry_origin)

    _on_address_read(nodes[read_at].registry.app, address_path, flip)
    env = SimpleNamespace(
        app=source.server.app,
        client=source.client,
        registry=source.registry,
        team_sk=source.team_sk,
        team_did=source.team_did,
    )
    existing = RegisteredMessagingActor(
        signing_key=bytes(key),
        did_key=did_key,
        stable_id=stable,
        address=f"{domain}/gina",
        team_id=source.team_id,
        agent_id="",
        certificate="",
    )
    actor = await admit_messaging_actor(
        env, alias="gina", team_id=source.team_id, existing_identity=existing
    )
    row = await source.db.fetch_one(
        "SELECT standing_issuer, standing_identity_issuer FROM {{tables.agents}} "
        "WHERE agent_id=$1",
        UUID(actor.agent_id),
    )
    return row, reads, source.registry_origin


@pytest.mark.asyncio
async def test_a_proof_read_from_another_registry_is_not_reattributed_by_a_later_route(
    route_pair,
):
    row, reads, source_origin = await _connect_with_address_routed(
        route_pair, read_at="target", then="source"
    )
    # The address proof came from the target registry; routing then moved to
    # the team's own registry before the snapshot was built.
    assert reads == ["target"]
    assert row["standing_issuer"] == source_origin
    assert row["standing_identity_issuer"] is None


@pytest.mark.asyncio
async def test_every_proof_from_the_standing_registry_keeps_a_reusable_snapshot(
    route_pair,
):
    row, reads, source_origin = await _connect_with_address_routed(
        route_pair, read_at="source", then="source"
    )
    assert reads == ["source"]
    assert row["standing_identity_issuer"] == source_origin


@pytest.mark.asyncio
async def test_a_proof_from_another_registry_leaves_no_reusable_snapshot(route_pair):
    row, reads, _source_origin = await _connect_with_address_routed(
        route_pair, read_at="target", then="target"
    )
    assert reads == ["target"]
    assert row["standing_identity_issuer"] is None
