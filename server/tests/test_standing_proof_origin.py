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


def _route_by_resolver(app, routes):
    """Route each domain the source server's registry client reads by ``routes``.

    The client's domain resolver is the configured per-domain registry
    selection; the test changes ``routes`` between reads.
    """
    from awid.registry import CachedRegistryClient

    from aweb.application_state import application_registry_client

    client = application_registry_client(app.state)
    default = client.registry_url

    async def resolve(domain):
        return routes.get(domain, default)

    routed = CachedRegistryClient(
        client.registry_url,
        client.redis_client,
        timeout_seconds=client.timeout_seconds,
        transport=client.transport,
        base_url=client.base_url,
        domain_registry_resolver=resolve,
        service_token=client.service_token,
        member_signing_keys=client.member_signing_keys,
        domain_verifier=client.domain_verifier,
        registry_origin_context=client.registry_origin_context,
    )
    resources = getattr(app.state, "native_resources", None)
    if resources is not None:
        object.__setattr__(resources, "registry_client", routed)
    else:
        app.state.awid_registry_client = routed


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
    routes = {domain: nodes[read_at].registry_origin}
    _route_by_resolver(source.server.app, routes)
    reads = []
    address_path = f"/v1/namespaces/{domain}/addresses/gina"

    def flip():
        reads.append(read_at)
        routes[domain] = nodes[then].registry_origin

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


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("key_origin", "address_origin", "expected"),
    [
        ("https://registry.one", "https://registry.one", "https://registry.one"),
        ("https://registry.one", "https://registry.two", None),
        ("https://registry.one", None, None),
        (None, "https://registry.one", None),
    ],
    ids=["same-origin", "split-origin", "unknown-address-origin", "unknown-key-origin"],
)
async def test_the_snapshot_issuer_comes_only_from_recorded_proof_origins(
    key_origin, address_origin, expected
):
    """An unknown origin (a value decoded from a cache, say) gives no snapshot."""
    from awid.identity_observation import IdentityBinding

    from aweb.routes.connect import _verified_standing_identity

    binding = IdentityBinding(
        "did:aw:example",
        "origin.test/gina",
        fresh_observation=True,
        did_key="did:key:z6Mkexample",
        key_origin=key_origin,
        address_origin=address_origin,
    )
    request = SimpleNamespace(
        state=SimpleNamespace(id_chain=None, id_chain_result=None, identity_kind=None)
    )
    evidence = await _verified_standing_identity(request, {"identity_binding": binding})
    assert evidence.issuer == expected
