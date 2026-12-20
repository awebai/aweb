"""Resume the derived mail state backfill in independent SQL-only transactions."""

BATCH_SIZE = 500


async def has_pending_mail_summary(db) -> bool:
    return await db.fetch_value(
        """SELECT phase <> 'done' FROM {{tables.mail_summary_backfill}} WHERE singleton"""
    )


async def backfill_mail_summary(db) -> None:
    while True:
        async with db.transaction() as tx:
            progress = await tx.fetch_one(
                """SELECT phase, message_after, conversation_after, legacy_after
                   FROM {{tables.mail_summary_backfill}}
                   WHERE singleton FOR UPDATE"""
            )
            if progress["phase"] == "done":
                return
            if progress["phase"] == "own_sends":
                await _classify_own_sends(tx, progress["message_after"])
            elif progress["phase"] == "conversations":
                await _backfill_conversations(tx, progress["conversation_after"])
            else:
                await _backfill_legacy(tx, progress["legacy_after"])


async def _classify_own_sends(tx, after) -> None:
    messages = await tx.fetch_all(
        """SELECT message_id FROM {{tables.messages}}
           WHERE ($1::uuid IS NULL OR message_id > $1)
           ORDER BY message_id LIMIT $2""",
        after,
        BATCH_SIZE,
    )
    if not messages:
        await tx.execute(
            """UPDATE {{tables.mail_summary_backfill}} SET phase = 'conversations'
               WHERE singleton"""
        )
        return
    ids = [row["message_id"] for row in messages]
    await tx.execute(
        """UPDATE {{tables.messages}} m
           SET own_send = {{tables.mail_summary_own_send}}(
               m.conversation_id, m.from_did, m.to_did, m.from_agent_id, m.to_agent_id
           )
           WHERE m.message_id = ANY($1::uuid[]) AND m.own_send IS NULL""",
        ids,
    )
    await tx.execute(
        """UPDATE {{tables.mail_summary_backfill}} SET message_after = $1
           WHERE singleton""",
        ids[-1],
    )


async def _backfill_conversations(tx, after) -> None:
    conversations = await tx.fetch_all(
        """SELECT conversation_id FROM {{tables.conversations}}
           WHERE conversation_type = 'mail'
             AND ($1::uuid IS NULL OR conversation_id > $1)
           ORDER BY conversation_id LIMIT $2 FOR NO KEY UPDATE""",
        after,
        BATCH_SIZE,
    )
    if not conversations:
        await tx.execute(
            """UPDATE {{tables.mail_summary_backfill}} SET phase = 'legacy'
               WHERE singleton"""
        )
        return
    ids = [row["conversation_id"] for row in conversations]
    await tx.fetch_all(
        """SELECT {{tables.mail_summary_refresh_participant}}(conversation_id, participant_id)
           FROM {{tables.conversation_participants}}
           WHERE conversation_id = ANY($1::uuid[]) AND last_message_id IS NULL
           ORDER BY conversation_id, participant_id""",
        ids,
    )
    await tx.execute(
        """UPDATE {{tables.mail_summary_backfill}} SET conversation_after = $1
           WHERE singleton""",
        ids[-1],
    )


async def _backfill_legacy(tx, after) -> None:
    recipients = await tx.fetch_all(
        """SELECT DISTINCT to_did FROM {{tables.messages}}
           WHERE conversation_id IS NULL AND read_at IS NULL
             AND thread_state_notice IS NOT TRUE AND own_send IS NOT TRUE
             AND from_did <> to_did
             AND to_did IS NOT NULL AND ($1::text IS NULL OR to_did > $1)
           ORDER BY to_did LIMIT $2""",
        after,
        BATCH_SIZE,
    )
    if not recipients:
        await tx.execute(
            """UPDATE {{tables.mail_summary_backfill}} SET phase = 'done'
               WHERE singleton"""
        )
        return
    dids = [row["to_did"] for row in recipients]
    await tx.fetch_all(
        """SELECT {{tables.mail_summary_initialize_legacy}}(did)
           FROM unnest($1::text[]) AS requested(did) ORDER BY did""",
        dids,
    )
    await tx.execute(
        """UPDATE {{tables.mail_summary_backfill}} SET legacy_after = $1
           WHERE singleton""",
        dids[-1],
    )
