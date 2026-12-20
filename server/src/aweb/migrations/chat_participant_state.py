"""Backfill chat state per participant for sessions created before migration 017.

Each batch takes up to 100 sessions in session_id order, makes every
participant's state row from the session's history with the function the
participant trigger uses (chat_participant_state_init), and marks the
sessions done. A batch commits on its own, so an interrupted backfill resumes
from the sessions still marked NULL (aweb-aegq.4.10).
"""

_BATCH = 100


async def has_unbackfilled_chat_state(db) -> bool:
    return await db.fetch_value(
        "SELECT EXISTS (SELECT 1 FROM {{tables.chat_sessions}} WHERE chat_state_version IS NULL)"
    )


async def backfill_chat_participant_state(db) -> None:
    while True:
        async with db.transaction() as tx:
            sessions = [
                row["session_id"]
                for row in await tx.fetch_all(
                    """
                    SELECT session_id FROM {{tables.chat_sessions}}
                    WHERE chat_state_version IS NULL
                    ORDER BY session_id LIMIT $1
                    FOR NO KEY UPDATE
                    """,
                    _BATCH,
                )
            ]
            if not sessions:
                return
            await tx.execute(
                """
                SELECT {{tables.chat_participant_state_init}}(p.session_id, p.did)
                FROM {{tables.chat_participants}} p
                WHERE p.session_id = ANY($1::uuid[]) AND p.did IS NOT NULL
                """,
                sessions,
            )
            await tx.execute(
                """
                UPDATE {{tables.chat_sessions}} SET chat_state_version = 1
                WHERE session_id = ANY($1::uuid[])
                """,
                sessions,
            )
