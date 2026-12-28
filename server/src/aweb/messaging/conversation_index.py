"""Read one participant's ordered conversation page before enriching it."""

from aweb.messaging.thread_notices import UNREAD_MAIL_SQL


def _chat_participants(session_id: str) -> str:
    # Both the optional peer filter and the displayed participants use the
    # canonical projection, falling back only for chats without coverage.
    return f"""
        WITH canonical AS (
            SELECT cp.did, cp.alias, cp.address
            FROM {{{{tables.conversations}}}} c
            JOIN {{{{tables.conversation_participants}}}} cp USING (conversation_id)
            WHERE c.conversation_id = {session_id} AND c.conversation_type = 'chat'
        )
        SELECT did, alias, address FROM canonical
        UNION ALL
        SELECT did, alias, address FROM {{{{tables.chat_participants}}}}
        WHERE session_id = {session_id} AND NOT EXISTS (SELECT 1 FROM canonical)
    """


def _mail_boundary(activity: str, row_id: str, kind: str) -> str:
    # Keep the released mixed-kind cursor while letting each mail branch seek
    # on its native timestamp/UUID index. The scalar tie check excludes the
    # cursor itself and the minimum UUID at a boundary for a later kind.
    cursor_kind = "left($5::text, length($5::text) - 36)"
    return f"""
        ({activity}, {row_id}) <= (
            COALESCE($4::timestamptz, 'infinity'::timestamptz),
            CASE
                WHEN $5::text IS NULL OR '{kind}' < {cursor_kind}
                    THEN 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid
                WHEN '{kind}' > {cursor_kind}
                    THEN '00000000-0000-0000-0000-000000000000'::uuid
                ELSE right($5::text, 36)::uuid
            END
        )
        AND ($4::timestamptz IS NULL OR {activity} < $4::timestamptz
            OR '{kind}' || {row_id}::text < $5::text)
    """


def _legacy_page(direction: str) -> str:
    return f"""
        SELECT m.message_id, m.created_at
        FROM {{{{tables.messages}}}} m
        WHERE m.conversation_id IS NULL AND m.{direction} = viewer.did
          AND {_mail_boundary("m.created_at", "m.message_id", "mail:legacy:")}
        ORDER BY m.created_at DESC, m.message_id DESC
        LIMIT ($6::int + 1)
    """


# Args: participant DIDs, peer DID/address, cursor timestamp/key, limit, type.
# Page keys retain the released textual tie-break, including legacy mail.
_PAGE_CANDIDATES = f"""
WITH candidates AS (
    SELECT DISTINCT owned.conversation_id AS row_id, 'mail' AS kind,
           'mail:' || owned.conversation_id::text AS cursor_key,
           owned.last_message_at AS created_at
    FROM unnest($1::text[]) AS viewer(did)
    CROSS JOIN LATERAL (
        SELECT cp.conversation_id, cp.last_message_at
        FROM {{{{tables.conversation_participants}}}} cp
        WHERE cp.did = viewer.did AND cp.last_message_at IS NOT NULL
          AND {_mail_boundary("cp.last_message_at", "cp.conversation_id", "mail:")}
          AND (($2::text IS NULL AND $3::text IS NULL) OR EXISTS (
              SELECT 1 FROM {{{{tables.conversation_participants}}}} peer
              WHERE peer.conversation_id = cp.conversation_id
                AND (peer.did = $2::text OR peer.address = $3::text)
          ))
        ORDER BY cp.last_message_at DESC, cp.conversation_id DESC
        LIMIT ($6::int + 1)
    ) owned
    WHERE $7::text IS NULL OR $7::text = 'mail'

    UNION ALL
    SELECT DISTINCT legacy.message_id, 'legacy',
           'mail:legacy:' || legacy.message_id::text, legacy.created_at
    FROM unnest($1::text[]) AS viewer(did)
    CROSS JOIN LATERAL (
        ({_legacy_page("from_did")})
        UNION ALL
        ({_legacy_page("to_did")})
    ) legacy
    WHERE ($7::text IS NULL OR $7::text = 'mail')
      AND $2::text IS NULL AND $3::text IS NULL

    UNION ALL
    -- The participant's maintained state holds each session's latest message
    -- time (aweb-aegq.4.10); sessions without a message are not listed.
    SELECT own.session_id, 'chat', 'chat:' || own.session_id::text, own.last_message_at
    FROM {{{{tables.chat_participant_state}}}} own
    WHERE ($7::text IS NULL OR $7::text = 'chat') AND own.did = ($1::text[])[1]
      AND own.last_message_seq IS NOT NULL
      AND (($2::text IS NULL AND $3::text IS NULL) OR EXISTS (
          SELECT 1 FROM ({_chat_participants("own.session_id")}) peer
          WHERE peer.did = $2::text OR peer.address = $3::text
      ))
), boundary AS MATERIALIZED (
    SELECT row_id, kind, cursor_key, created_at
    FROM candidates
    WHERE $4::timestamptz IS NULL OR created_at < $4::timestamptz
       OR (created_at = $4::timestamptz AND cursor_key < $5::text)
    ORDER BY created_at DESC, cursor_key DESC
    LIMIT ($6::int + 1)
), page AS MATERIALIZED (
    SELECT row_id, kind, cursor_key, created_at
    FROM boundary ORDER BY created_at DESC, cursor_key DESC LIMIT $6::int
)
"""


def _items(has_more: str) -> str:
    """Each page row's item; the list and the read by id share it."""
    return f"""
SELECT p.*, {has_more} AS has_more,
       mail.message_id, mail.first_message_id, mail.first_message_at, mail.status, mail.subject, mail.title,
       mail.from_address, mail.to_alias, mail.to_did,
       mail.state_question_message_id, mail.state_answer_message_id,
       mail.state_resolve_message_id, mail.state_opaque, mail.thread_line_ids,
       mail.team_id, mail.newest_message_id,
       COALESCE(mail.from_alias, chat.from_alias) AS from_alias,
       COALESCE(mail.from_did, chat.from_did) AS from_did,
       COALESCE(mail.preview, chat.preview) AS preview,
       COALESCE(mail.unread_count, chat.unread_count) AS unread_count,
       COALESCE(mail.participants, chat.participants) AS participants,
       chat.participant_details, chat.participant_dids, chat.participant_addresses
FROM page p
LEFT JOIN LATERAL (
    SELECT newest.message_id, newest.from_alias, newest.from_did, newest.from_address,
           newest.to_alias, newest.to_did, newest.subject,
           LEFT(COALESCE(newest.body, ''), 100) AS preview,
           first.message_id AS first_message_id, first.created_at AS first_message_at,
           c.state_question_message_id, c.state_answer_message_id,
           c.state_resolve_message_id, c.state_opaque,
           c.team_id,
           (SELECT m.message_id FROM {{{{tables.messages}}}} m
            WHERE p.kind = 'mail' AND m.conversation_id = p.row_id
            ORDER BY m.created_at DESC, m.message_id DESC LIMIT 1) AS newest_message_id,
           ARRAY(SELECT line.message_id FROM {{{{tables.conversation_thread_lines}}}} line
                 WHERE p.kind = 'mail' AND line.conversation_id = p.row_id) AS thread_line_ids,
           CASE WHEN first.content_mode = 'encrypted_v2' THEN '' ELSE first.subject END AS title,
           CASE WHEN p.kind = 'mail' THEN own.unread_count
                WHEN newest.to_did = ANY($1::text[]) AND newest.from_did <> ALL($1::text[])
                    AND {UNREAD_MAIL_SQL.replace("m.", "newest.")}
                THEN 1 ELSE 0 END AS unread_count,
           CASE WHEN c.status = 'active' AND c.expires_at <= CURRENT_TIMESTAMP
                THEN 'expired' ELSE c.status END AS status,
           ARRAY[
               COALESCE(NULLIF(BTRIM(newest.from_alias), ''), newest.from_did),
               COALESCE(NULLIF(BTRIM(newest.to_alias), ''), newest.to_did)
           ] AS participants
    FROM (SELECT 1) AS page_row
    LEFT JOIN {{{{tables.conversation_participants}}}} own
      ON p.kind = 'mail' AND own.conversation_id = p.row_id AND own.did = ($1::text[])[1]
    JOIN {{{{tables.messages}}}} newest
      ON newest.message_id = CASE WHEN p.kind = 'legacy' THEN p.row_id ELSE own.last_message_id END
    JOIN {{{{tables.messages}}}} first ON first.message_id =
        CASE WHEN p.kind = 'legacy' THEN p.row_id ELSE (
            SELECT m.message_id FROM {{{{tables.messages}}}} m
            WHERE m.conversation_id = p.row_id
            ORDER BY m.created_at, m.message_id
            LIMIT 1
        ) END
    LEFT JOIN {{{{tables.conversations}}}} c ON c.conversation_id = newest.conversation_id
) mail ON p.kind IN ('mail', 'legacy')
LEFT JOIN LATERAL (
    SELECT lm.from_alias, lm.from_did, LEFT(COALESCE(lm.body, ''), 100) AS preview,
           (SELECT ps.unread_count FROM {{{{tables.chat_participant_state}}}} ps
            WHERE ps.session_id = p.row_id AND ps.did = own.did) AS unread_count,
           labels.participant_details, labels.participants,
           labels.participant_dids, labels.participant_addresses
    FROM {{{{tables.chat_participants}}}} own
    JOIN LATERAL (
        SELECT message_id FROM {{{{tables.chat_messages}}}}
        WHERE session_id = p.row_id ORDER BY created_at DESC, message_id DESC LIMIT 1
    ) last_id ON TRUE
    JOIN {{{{tables.chat_messages}}}} lm ON lm.message_id = last_id.message_id
    CROSS JOIN LATERAL (
        SELECT jsonb_agg(jsonb_build_object('did', cp.did, 'alias', cp.alias, 'address', cp.address)
                         ORDER BY cp.alias, cp.did) AS participant_details,
               array_agg(cp.alias ORDER BY cp.alias, cp.did) AS participants,
               array_agg(cp.did ORDER BY cp.alias, cp.did) AS participant_dids,
               array_agg(cp.address ORDER BY cp.alias, cp.did) AS participant_addresses
        FROM ({_chat_participants("p.row_id")}) cp
    ) labels
    WHERE p.kind = 'chat' AND own.session_id = p.row_id AND own.did = ($1::text[])[1]
) chat ON p.kind = 'chat'
"""


CONVERSATION_PAGE_SQL = (
    _PAGE_CANDIDATES
    + _items("(SELECT count(*) > $6::int FROM boundary)")
    + "ORDER BY p.created_at DESC, p.cursor_key DESC\n"
)

# Args: participant DIDs, the conversation, chat session or legacy message ID.
# One caller's item by key, with the list's item: keyed reads only, whatever
# the thread's length. Nothing when the caller is no participant.
CONVERSATION_BY_ID_SQL = """
WITH page AS MATERIALIZED (
    (SELECT cp.conversation_id AS row_id, 'mail' AS kind,
            'mail:' || cp.conversation_id::text AS cursor_key,
            cp.last_message_at AS created_at
     FROM {{tables.conversation_participants}} cp
     WHERE cp.conversation_id = $2::uuid AND cp.did = ($1::text[])[1]
       AND cp.last_message_at IS NOT NULL)
    UNION ALL
    (SELECT m.message_id, 'legacy', 'mail:legacy:' || m.message_id::text, m.created_at
     FROM {{tables.messages}} m
     WHERE m.message_id = $2::uuid AND m.conversation_id IS NULL
       AND (m.from_did = ANY($1::text[]) OR m.to_did = ANY($1::text[])))
    UNION ALL
    (SELECT own.session_id, 'chat', 'chat:' || own.session_id::text, own.last_message_at
     FROM {{tables.chat_participant_state}} own
     WHERE own.session_id = $2::uuid AND own.did = ($1::text[])[1]
       AND own.last_message_seq IS NOT NULL)
)
"""
CONVERSATION_BY_ID_SQL += _items("false")
