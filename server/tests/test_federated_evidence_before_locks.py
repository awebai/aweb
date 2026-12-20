"""Federated delivery never holds a transaction or row lock while it reads remote authority.

Phase B commits a federated message under the receipt, residence and cohort
locks and decides delivery there (docs/identity-messaging-contract.md:91-108).
The contact-domain evidence that decision may use comes from the sender's
domain registry; it is read once per request before the transaction, the same
mechanism native sends use (aweb-aegq.2.1).
"""

from __future__ import annotations

import asyncio

import pytest
from awid.external_http import PinnedRegistryHTTP

from chat_pair_support import route_pair as route_pair
from messaging_actor_support import set_messaging_inbound_mode
from test_contact_domains import _opt_in
from test_messages_http import _federated_mail_payload, _registered_routing_pair
from test_send_evidence_before_locks import eventually

__all__ = ["route_pair"]


@pytest.mark.asyncio
async def test_a_federated_delivery_waiting_on_domain_authority_holds_no_transaction(
    route_pair, monkeypatch
):
    world = await _registered_routing_pair(route_pair)
    sender, recipient = world.source.actor, world.target.actor
    env = world.target.env
    domain = sender.address.split("/", 1)[0]
    # A contacts-only recipient admits the sender through a domain opt-in, so
    # the decision reads the sender domain's current status.
    await set_messaging_inbound_mode(env, recipient, "contacts_only")
    await _opt_in(env, recipient, domain)

    waiting: asyncio.Queue[asyncio.Event] = asyncio.Queue()
    read_status = PinnedRegistryHTTP.read_namespace_status

    async def held_status(client, name):
        release = asyncio.Event()
        await waiting.put(release)
        await release.wait()
        return await read_status(client, name)

    monkeypatch.setattr(PinnedRegistryHTTP, "read_namespace_status", held_status)
    payload = _federated_mail_payload(
        sender_sk=sender.signing_key,
        sender_did_key=sender.did_key,
        sender_did_aw=sender.stable_id,
        sender_address=sender.address,
        sender_delivery_origin=world.source.node.origin,
        target_address=recipient.address,
        target_did_aw=recipient.stable_id,
        target_did_key=recipient.did_key,
        target_delivery_origin=world.target.node.origin,
    )
    sending = asyncio.create_task(
        env.client.post("/v1/federation/messages", json=payload)
    )

    async def no_open_transaction() -> bool:
        return not await world.target.node.db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND state LIKE 'idle in transaction%'"
        )

    held_reads = 0
    while True:
        getting = asyncio.ensure_future(waiting.get())
        async with asyncio.timeout(10):
            done, _ = await asyncio.wait(
                {getting, sending}, return_when=asyncio.FIRST_COMPLETED
            )
        if getting not in done:
            getting.cancel()
            break
        release = getting.result()
        held_reads += 1
        try:
            # While the remote read waits, no transaction (with the receipt,
            # residence and cohort locks) is open on the recipient's server.
            assert await eventually(no_open_transaction)
        finally:
            release.set()
    assert held_reads >= 1
    delivered = await sending
    assert delivered.status_code == 200, delivered.text
