"""Transactional append for standing dependency invalidations."""

import secrets


def new_handle() -> bytes:
    return secrets.token_bytes(16)


class StandingFeedUnavailableError(RuntimeError):
    """The committed feed position cannot be allocated."""


async def append_invalidation(tx, handle: bytes) -> None:
    """Append under the existing mutation transaction, after its object locks."""
    position = await tx.fetch_value(
        """
        UPDATE {{tables.standing_feed_head}}
        SET position = position + 1
        WHERE singleton AND position < 9223372036854775807
        RETURNING position
        """
    )
    if position is None:
        raise StandingFeedUnavailableError("Cannot allocate a standing feed position")
    await tx.execute(
        """
        INSERT INTO {{tables.standing_feed_entries}} (position, handle)
        VALUES ($1, $2)
        """,
        position,
        handle,
    )
