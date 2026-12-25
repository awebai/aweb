"""How much of an ID's log the server reads at another service's registry, when it
accepts a message (docs/identity-messaging-contract.md, "Strict Cross-Registry
Sender Authority"): on two servers, each on a registry of its own."""

import threading

import pytest
from awid import external_registry
from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.federation_errors import FederationAuthorityError
from awid.identity_log_verify import verify_identity_log
from aweb.federation.authority import AuthorityClaim
from chat_pair_support import route_pair as route_pair


async def _identity(node, name, entries):
    """An identity at ``node``'s registry whose log has ``entries`` entries."""
    client = node.registry_client
    key, public = generate_keypair()
    did = did_from_public_key(public)
    stable = stable_id_from_did_key(did)
    await client.register_did(did, key)
    for _ in range(entries - 1):
        new_key, public = generate_keypair()
        did = did_from_public_key(public)
        await client.rotate_key(stable, did, key, new_key)
        key = new_key
    await client.register_address(node.domain, name, stable, node.team_sk, did)
    return AuthorityClaim(
        canonical_address=f"{node.domain}/{name}",
        did_aw=stable,
        current_did_key=did,
        delivery_origin="",
    )


@pytest.mark.asyncio
async def test_a_log_over_the_limit_is_refused_and_one_at_it_is_read(
    route_pair,  # noqa: F811
    monkeypatch,
):
    pair, limit = route_pair, external_registry.MAX_READ_LOG_ENTRIES
    checked_in = []

    def checked(**log):
        checked_in.append(threading.current_thread())
        return verify_identity_log(**log)

    monkeypatch.setattr(external_registry, "verify_identity_log", checked)
    authority = pair.target.server.app.state.federation_authority
    longest = await _identity(pair.source, "longest", limit)
    longer = await _identity(pair.source, "longer", limit + 1)

    authorized = await authority.authorize(longest, source_ip="192.0.2.1")
    assert authorized.canonical_address == longest.canonical_address
    assert len(checked_in) == 1
    assert checked_in[0] is not threading.current_thread(), "others are served"

    with pytest.raises(FederationAuthorityError) as refused:
        await authority.authorize(longer, source_ip="192.0.2.1")
    assert refused.value.reason == "sender_identity_evidence_too_large"
    assert refused.value.did_aw == longer.did_aw
    assert not refused.value.retryable
    assert len(checked_in) == 1
    kept = await pair.target.server.db.get_manager("aweb").fetch_all(
        "SELECT did_aw FROM {{tables.federation_did_checkpoints}}"
    )
    assert [row["did_aw"] for row in kept] == [longest.did_aw]

    # The registry itself reads the logs that it holds, whatever their length.
    log = await pair.source.registry_client._request_json(
        "GET", f"/v1/did/{longer.did_aw}/log"
    )
    assert verify_identity_log(did_aw=longer.did_aw, entries=log).seq == limit + 1
