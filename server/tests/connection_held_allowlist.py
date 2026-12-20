"""Holders still allowed to wait on the network with a connection held.

Each key is a holder as connection_held_guard names it (aweb/<path>.py:<function>),
and each value is the card that removes it. A card's fix deletes its entries;
the list may only shrink, and a new entry needs its own card.
"""

ALLOWLIST: dict[str, str] = {
    # Federated inbound phase B reads registry standing under its locks (PR 456).
    "aweb/federation/delivery.py:_deliver_federated_phase_b": "aweb-aegq.2.1",
    # The federation mutation outbox runs its callbacks under the row locks (PR 458).
    "aweb/federation/delivery.py:deliver_federation_mutation_outbox": "aweb-aegq.2.2",
    # Lifecycle outbox replay does its Redis effects under the row locks (PR 460).
    "aweb/lifecycle.py:replay_lifecycle_side_effects": "aweb-aegq.2.3",
    # The retirement cascade reads presence and grant standing under its locks (PR 457).
    "aweb/lifecycle.py:apply_lifecycle_cascade": "aweb-aegq.2.4",
    # The presence sweep holds the stage owner's transaction across its reads (PR 461).
    "aweb/maintenance.py:run_native_maintenance": "aweb-aegq.2.5",
    "aweb/presence_transitions.py:reconcile_presence": "aweb-aegq.2.5",
}
