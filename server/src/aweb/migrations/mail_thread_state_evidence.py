"""Choose the state pointers of mail threads stored before migrations 023 and 033.

Each batch takes up to 100 mail conversations in conversation_id order and
reads each one's mail again with the function that a late writer uses
(rebuild_thread_evidence). A batch commits on its own with its place, so an
interrupted backfill resumes after the last batch (aweb-aegq.4.11.1).
"""

from aweb.messaging.thread_evidence import rebuild_thread_evidence

BATCH_SIZE = 100


async def has_pending_thread_evidence(db) -> bool:
    return await db.fetch_value(
        "SELECT NOT done FROM {{tables.mail_thread_state_backfill}} WHERE singleton"
    )


async def backfill_thread_evidence(db) -> None:
    while True:
        async with db.transaction() as tx:
            progress = await tx.fetch_one(
                """SELECT conversation_after, done
                   FROM {{tables.mail_thread_state_backfill}}
                   WHERE singleton FOR UPDATE"""
            )
            if progress["done"]:
                return
            # The lock a mail's storage takes: a thread is read whole or not yet.
            conversations = await tx.fetch_all(
                """SELECT conversation_id FROM {{tables.conversations}}
                   WHERE conversation_type = 'mail'
                     AND ($1::uuid IS NULL OR conversation_id > $1)
                   ORDER BY conversation_id LIMIT $2 FOR NO KEY UPDATE""",
                progress["conversation_after"],
                BATCH_SIZE,
            )
            if not conversations:
                await tx.execute(
                    """UPDATE {{tables.mail_thread_state_backfill}} SET done = true
                       WHERE singleton"""
                )
                return
            for conversation in conversations:
                await rebuild_thread_evidence(tx, conversation["conversation_id"])
            await tx.execute(
                """UPDATE {{tables.mail_thread_state_backfill}}
                   SET conversation_after = $1 WHERE singleton""",
                conversations[-1]["conversation_id"],
            )
