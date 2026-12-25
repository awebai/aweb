"""How much of an ID's log the server reads at another service's registry, when it
accepts a message (docs/identity-messaging-contract.md, "Strict Cross-Registry
Sender Authority"): on two servers, each on a registry of its own."""

import json
import threading

import httpx
import pytest
from awid import external_registry
from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.federation_errors import FederationAuthorityError
from awid.identity_log_verify import verify_identity_log
from aweb.federation.authority import AuthorityClaim
from chat_pair_support import route_pair as route_pair


async def _identities(node):
    """Two identities at ``node``'s registry: one with the longest log that the
    server reads, and one with an entry more. Each as a claim, with its log."""
    limit = external_registry.MAX_ANSWER_BYTES
    longer = await _identity(node, "longer", lambda size, _: size > limit)
    entries = len(json.loads(longer[1]))
    longest = await _identity(node, "longest", lambda _, log: len(log) == entries - 1)
    assert len(longest[1]) <= limit < len(longer[1])
    return longest, longer


async def _identity(node, name, done):
    """An identity that changes its key until ``done`` with the size of its log."""
    client = node.registry_client
    key, public = generate_keypair()
    did = did_from_public_key(public)
    stable = stable_id_from_did_key(did)
    await client.register_did(did, key)
    async with httpx.AsyncClient(base_url=node.registry_origin) as http:
        while True:
            log = (await http.get(f"/v1/did/{stable}/log")).content
            if done(len(log), json.loads(log)):
                break
            new_key, public = generate_keypair()
            did = did_from_public_key(public)
            await client.rotate_key(stable, did, key, new_key)
            key = new_key
    await client.register_address(node.domain, name, stable, node.team_sk, did)
    claim = AuthorityClaim(
        canonical_address=f"{node.domain}/{name}",
        did_aw=stable,
        current_did_key=did,
        delivery_origin="",
    )
    return claim, log


@pytest.mark.asyncio
async def test_a_log_over_the_limit_is_refused_and_one_at_it_is_read(
    route_pair,  # noqa: F811
    monkeypatch,
):
    # A registry of ours ends a log at 128 key changes, below the limit.
    monkeypatch.setattr(external_registry, "MAX_ANSWER_BYTES", 4 * 1024)
    pair, checked_in = route_pair, []

    def checked(**log):
        checked_in.append(threading.current_thread())
        return verify_identity_log(**log)

    monkeypatch.setattr(external_registry, "verify_identity_log", checked)
    authority = pair.target.server.app.state.federation_authority
    (longest, _), (longer, log) = await _identities(pair.source)

    authorized = await authority.authorize(longest, source_ip="192.0.2.1")
    assert authorized.canonical_address == longest.canonical_address
    assert len(checked_in) == 1
    assert checked_in[0] is not threading.current_thread(), "others are served"

    with pytest.raises(FederationAuthorityError) as refused:
        await authority.authorize(longer, source_ip="192.0.2.1")
    assert refused.value.reason == "sender_identity_evidence_too_large"
    assert not refused.value.retryable
    assert len(checked_in) == 1
    kept = await pair.target.server.db.get_manager("aweb").fetch_all(
        "SELECT did_aw FROM {{tables.federation_did_checkpoints}}"
    )
    assert [row["did_aw"] for row in kept] == [longest.did_aw]

    # Whoever holds the log reads it whole.
    entries = json.loads(log)
    verified = verify_identity_log(did_aw=longer.did_aw, entries=entries)
    assert verified.seq == len(entries)
