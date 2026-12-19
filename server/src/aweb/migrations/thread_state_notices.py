"""Classify rows written before the native writer recorded notice disposition."""

from aweb.messaging.thread_notices import is_thread_state_notice

# Match the partial index in migration 003.
_UNCLASSIFIED = """
    thread_state_notice IS NULL AND read_at IS NULL
    AND body IN ('Resolved.', 'Reopened.')
    AND conversation_id IS NOT NULL AND signature IS NOT NULL
    AND signed_payload IS NOT NULL AND content_mode = 'legacy_plaintext_v1'
"""


async def has_unclassified_thread_state_notices(db) -> bool:
    return await db.fetch_value(
        f"SELECT EXISTS (SELECT 1 FROM {{{{tables.messages}}}} WHERE {_UNCLASSIFIED})"
    )


async def classify_stored_thread_state_notices(db) -> None:
    # Limit each batch and leave processed rows out of the next one.
    while rows := await db.fetch_all(
        f"""
        SELECT message_id, conversation_id, from_did, to_did, subject, body,
               content_mode, signature, signed_payload
        FROM {{{{tables.messages}}}} WHERE {_UNCLASSIFIED}
        ORDER BY message_id LIMIT 100
        """
    ):
        notices = [
            await is_thread_state_notice(db, historical=True, **row) for row in rows
        ]
        await db.execute(
            """
            UPDATE {{tables.messages}} m SET thread_state_notice = classified.notice
            FROM unnest($1::uuid[], $2::boolean[]) AS classified(message_id, notice)
            WHERE m.message_id = classified.message_id AND m.thread_state_notice IS NULL
            """,
            [row["message_id"] for row in rows],
            notices,
        )
