"""An address whose name was registered before the name rule."""

from __future__ import annotations

from awid.address_names import address_name_key


async def spell_as_before_the_name_rule(db, name: str, older: str) -> None:
    """Give the live address ``name`` a spelling no route registers any more."""
    # unreachable-state: a name registered before awid-service 0.5.45 refused all but its lower-case grammar.
    await db.execute(
        "UPDATE {{tables.public_addresses}} SET name = $2, name_key = $3 "
        "WHERE name = $1 AND deleted_at IS NULL",
        name,
        older,
        address_name_key(older),
    )
