"""Holders still allowed to wait on the network with a connection held.

Each key is a holder as connection_held_guard names it (aweb/<path>.py:<function>),
and each value is the card that removes it. A card's fix deletes its entries;
the list may only shrink, and a new entry needs its own card.
"""

ALLOWLIST: dict[str, str] = {
    # The presence sweep holds the stage owner's transaction across its reads (PR 461).
    "aweb/maintenance.py:run_native_maintenance": "aweb-aegq.2.5",
    "aweb/presence_transitions.py:reconcile_presence": "aweb-aegq.2.5",
}
