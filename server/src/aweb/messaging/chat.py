from __future__ import annotations

import json
from aweb.messaging.kinds import ContentMode
from aweb.messaging.chat_storage import (
    store_chat as _store_chat,
    parse_optional_uuid,
)

from aweb.messaging.recipient_lookup import (
    get_agent_by_id as get_agent_by_id,
    resolve_agent_by_did as resolve_agent_by_did,
)

from aweb.human_channels.contract import ContractError
from aweb.human_channels.participants import require_native_participant_input
from aweb.service_errors import ValidationError

from aweb.agent_wake import agent_wake_scope, record_did_wakes
from aweb.recipient_changes import (
    append_change_targets,
    change_transaction,
    did_change_targets,
)

import logging
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import asyncpg
from pgdbm.errors import QueryError

from aweb.messaging.conversations import (
    find_active_one_to_one_conversation_between,
)
from aweb.service_errors import (
    ConflictError,
    NotFoundError,
    ServiceError,
)

# Public Python port: Cloud v0.8.80 auth_bridge_oss_cases consumes
# send_in_session. Keep one callable.
send_in_session = _store_chat

logger = logging.getLogger(__name__)

HANG_ON_EXTENSION_SECONDS = 300
MAX_CHAT_MARK_READ_IDS = 1000


def _json_object(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


async def resolve_session_actor_did(
    db_infra, *, session_id: UUID, actor_dids: list[str]
) -> str:
    """Return the caller's participant DID in a chat session, or "" when it is not a participant."""
    if not actor_dids:
        return ""
    aweb_db = db_infra.get_manager("aweb")
    row = await aweb_db.fetch_one(
        """
        SELECT did
        FROM {{tables.chat_participants}}
        WHERE session_id = $1
          AND did = ANY($2::text[])
        ORDER BY CASE WHEN did = $3 THEN 0 ELSE 1 END
        LIMIT 1
        """,
        session_id,
        actor_dids,
        actor_dids[0],
    )
    return (row.get("did") or "").strip() if row else ""


def _participant_did(row: dict[str, Any]) -> str:
    try:
        require_native_participant_input(row)
    except ContractError as error:
        raise ValidationError(str(error)) from error
    return (row.get("did") or row.get("did_aw") or row.get("did_key") or "").strip()


async def record_chat_session_wakes(aweb_db, *, session_id: UUID) -> None:
    """Record a chat wake for each participant of a session (departed ones too:
    leaving does not end their pending state)."""
    async with change_transaction(aweb_db) as tx:
        rows = await tx.fetch_all(
            """SELECT p.did, s.team_id FROM {{tables.chat_participants}} p
               JOIN {{tables.chat_sessions}} s USING (session_id)
               WHERE p.session_id = $1""",
            session_id,
        )
        if rows:
            await append_change_targets(
                tx,
                did_change_targets(
                    (row["did"] for row in rows),
                    "chat_session",
                    session_id,
                    conversation_id=session_id,
                    team_id=rows[0]["team_id"],
                ),
            )
    record_did_wakes((row["did"] for row in rows), "chat")


async def wake_chat_session_participants(
    aweb_db, publisher, *, session_id: UUID
) -> None:
    """Wake every participant after a change only Redis records: waiting
    presence changes sender_waiting and lifts a viewer's own suppression."""
    try:
        with agent_wake_scope(publisher):
            await record_chat_session_wakes(aweb_db, session_id=session_id)
    except Exception:
        logger.warning("Chat session wake failed for %s", session_id, exc_info=True)


async def find_session_between(
    db,
    *,
    did_a: str,
    did_b: str,
) -> UUID | None:
    """Find the active canonical one-to-one chat shared by the two participant DIDs."""
    conversation = await find_active_one_to_one_conversation_between(
        db,
        conversation_type="chat",
        did_a=did_a,
        did_b=did_b,
    )
    return UUID(conversation["conversation_id"]) if conversation is not None else None


async def _ensure_chat_conversation(
    executor,
    *,
    session_id: UUID,
    team_id: str | None,
    created_by_did: str,
    participants: list[dict[str, Any]],
) -> None:
    await executor.execute(
        """
        INSERT INTO {{tables.conversations}} (
            conversation_id, conversation_type, team_id, created_by_did
        )
        VALUES ($1, 'chat', $2, $3)
        """,
        session_id,
        team_id,
        created_by_did,
    )
    for participant in participants:
        await executor.execute(
            """
            INSERT INTO {{tables.conversation_participants}} (
                conversation_id, did, agent_id, alias, address, delivery_origin, current_did_key, transport_hint, role
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            """,
            session_id,
            participant["did"],
            participant["agent_id"],
            participant["alias"],
            participant["address"],
            participant.get("delivery_origin"),
            participant.get("current_did_key"),
            participant["transport_hint"],
            "initiator" if participant["did"] == created_by_did else "participant",
        )


async def validate_session_id(
    db,
    *,
    session_id: UUID,
    actor_dids: list[str],
) -> bool:
    """Allow a fresh UUID or an existing chat's active caller; never grant membership."""
    exists = await _chat_session_state(db, session_id=session_id, actor_dids=actor_dids)
    return exists


async def _chat_session_state(db, *, session_id: UUID, actor_dids: list[str]) -> bool:
    """Read a fresh UUID or the caller's existing canonical chat."""
    row = await db.get_manager("aweb").fetch_one(
        """
        SELECT s.session_id, c.conversation_type,
               EXISTS (
                   SELECT 1 FROM {{tables.chat_participants}} p
                   WHERE p.session_id = s.session_id
                     AND p.did = ANY($2::text[])
               ) AS caller_participant
        FROM {{tables.conversations}} c
        FULL OUTER JOIN {{tables.chat_sessions}} s ON s.session_id = c.conversation_id
        WHERE COALESCE(c.conversation_id, s.session_id) = $1
        """,
        session_id,
        actor_dids,
    )
    if row is None:
        return False
    if (
        row["conversation_type"] != "chat"
        or row["session_id"] is None
        or not row["caller_participant"]
    ):
        raise ConflictError("session_id is not an existing chat session of the caller")
    return True


async def ensure_session(
    db,
    *,
    team_id: str | None,
    participant_rows: list[dict[str, Any]],
    created_by: str,
    session_id: UUID | None = None,
) -> UUID:
    """Create canonical chat coverage or reuse an admitted active participant session."""
    aweb_db = db.get_manager("aweb")
    normalized_participants: list[dict[str, Any]] = []
    seen_dids: set[str] = set()
    for row in participant_rows:
        did = _participant_did(row)
        if not did or did in seen_dids:
            continue
        seen_dids.add(did)
        delivery_origin = (row.get("delivery_origin") or "").strip() or None
        transport_hint = (row.get("transport_hint") or "").strip()
        normalized_participants.append(
            {
                "did": did,
                "did_key": (row.get("did_key") or "").strip() or None,
                "agent_id": parse_optional_uuid(row.get("agent_id")),
                "alias": (row.get("alias") or did).strip(),
                "address": (row.get("address") or "").strip() or None,
                "delivery_origin": delivery_origin,
                "current_did_key": (
                    row.get("current_did_key") or row.get("did_key") or ""
                ).strip()
                or None,
                "transport_hint": transport_hint
                or ("federation:" + delivery_origin if delivery_origin else "local"),
            }
        )
    if len(normalized_participants) < 2:
        raise ServiceError("Chat session requires at least two participants")

    actor = normalized_participants[
        0
    ]  # Supplied by the authenticated adapter, never by target resolution.
    actor_dids = [actor["did"]]
    if session_id is not None:
        exists = await _chat_session_state(
            db, session_id=session_id, actor_dids=actor_dids
        )
        if exists:
            return UUID(str(session_id))

    if session_id is None and len(normalized_participants) == 2:
        existing = await find_session_between(
            db,
            did_a=normalized_participants[0]["did"],
            did_b=normalized_participants[1]["did"],
        )
        if existing is not None:
            return existing

    try:
        async with aweb_db.transaction() as tx:
            row = await tx.fetch_one(
                """
                INSERT INTO {{tables.chat_sessions}} (session_id, team_id, created_by)
                VALUES (COALESCE($1::uuid, gen_random_uuid()), $2, $3)
                RETURNING session_id
                """,
                session_id,
                team_id,
                created_by,
            )
            if not row:
                raise ServiceError("Failed to create chat session")
            session_id = row["session_id"]
            created_by_did = (
                created_by
                if created_by.startswith("did:")
                else normalized_participants[0]["did"]
            )

            for participant in normalized_participants:
                await tx.execute(
                    """
                    INSERT INTO {{tables.chat_participants}} (session_id, did, agent_id, alias, address, delivery_origin, current_did_key)
                    VALUES ($1, $2, $3, $4, $5, $6, $7)
                    """,
                    session_id,
                    participant["did"],
                    participant["agent_id"],
                    participant["alias"],
                    participant["address"],
                    participant["delivery_origin"],
                    participant["current_did_key"],
                )
            await _ensure_chat_conversation(
                tx,
                session_id=UUID(str(session_id)),
                team_id=team_id,
                created_by_did=created_by_did,
                participants=normalized_participants,
            )
    except (QueryError, asyncpg.exceptions.UniqueViolationError) as exc:
        cause = exc.__cause__ if isinstance(exc, QueryError) else exc
        if isinstance(cause, asyncpg.exceptions.UniqueViolationError):
            raise ConflictError("session_id already exists") from exc
        raise

    return UUID(str(session_id))


# The session list's page sizes: deployed clients read one unpaged response.
PENDING_PAGE_DEFAULT = 200
PENDING_PAGE_MAX = 500

# Session lookup by participant (aweb-aegq.4.10.1). The read starts from the
# caller's own sessions while they number at most this many, and otherwise
# from the participant's sessions when those are fewer. Either way it reads
# the smaller side, bounded by this cap.
PARTICIPANT_LOOKUP_SIDE_CAP = 200

PARTICIPANT_FILTER_REFUSAL = (
    "participant must be a did:aw, a did:key or an address (domain/name); "
    "an alias is not accepted: resolve it to the member's DID first"
)

# How each accepted form matches a participant row `px`; $5 is the value.
# A did:key also matches the current key of an identity with a did:aw, as in
# the own-message rule. Addresses compare without case, as clients do.
_PARTICIPANT_MATCH = {
    "did": "px.did = $5",
    "did_key": "(px.did = $5 OR px.current_did_key = $5)",
    "address": "(px.address IS NOT NULL AND lower(px.address) = lower($5))",
}


def parse_participant_filter(value: str) -> tuple[str, str]:
    """The form and value of a session lookup's participant, or ValueError."""
    text = (value or "").strip()
    if text.startswith("did:aw:") and len(text) > len("did:aw:"):
        return "did", text
    if text.startswith("did:key:z") and len(text) > len("did:key:z"):
        return "did_key", text
    if (
        not text.startswith("did:")
        and text.count("/") == 1
        and all(part for part in text.split("/"))
        and not any(character.isspace() for character in text)
    ):
        return "address", text
    raise ValueError(PARTICIPANT_FILTER_REFUSAL)


async def participant_lookup_page_sql(
    aweb_db, *, caller_did: str, participant: tuple[str, str]
) -> str:
    """The page query of the caller's sessions with `participant`.

    Its parameters are the session list's: $1 the caller's DID, $2 the row
    limit, $3 and $4 the keyset, and $5 the participant's value. Its rows are
    the list's page rows: session_id, last_message_at and unread_count. It reads the
    caller's state rows newest first and probes each session's participants
    while the caller has few sessions; past the cap it counts the
    participant's sessions, and when those are fewer it starts from them and
    probes the caller's state row by its key. When both sides are past the
    cap it stays caller-driven and reads until it has a page of matches, so
    that one case grows with the caller's sessions: a bounded plan for it
    would need a maintained pair index (aweb-aegq.4.10.1, known limit).
    """
    kind, value = participant
    match = _PARTICIPANT_MATCH[kind]
    own = await aweb_db.fetch_value(
        """
        SELECT count(*) FROM (
            SELECT 1 FROM {{tables.chat_participant_state}} ps
            WHERE ps.did = $1 LIMIT $2
        ) capped
        """,
        caller_did,
        PARTICIPANT_LOOKUP_SIDE_CAP + 1,
    )
    from_participant = False
    if own > PARTICIPANT_LOOKUP_SIDE_CAP:
        theirs = await aweb_db.fetch_value(  # nonliteral-call: the match is one of _PARTICIPANT_MATCH's literals
            f"""
            SELECT count(*) FROM (
                SELECT 1 FROM {{{{tables.chat_participants}}}} px
                WHERE {match.replace("$5", "$1")} LIMIT $2
            ) capped
            """,
            value,
            PARTICIPANT_LOOKUP_SIDE_CAP + 1,
        )
        from_participant = theirs <= PARTICIPANT_LOOKUP_SIDE_CAP
    keyset = (
        "($3::timestamptz IS NULL"
        " OR (ps.last_message_at, ps.session_id) < ($3::timestamptz, $4::uuid))"
    )
    if from_participant:
        return f"""
            WITH theirs AS MATERIALIZED (
                SELECT DISTINCT px.session_id
                FROM {{{{tables.chat_participants}}}} px
                WHERE {match} AND px.did <> $1
            )
            SELECT ps.session_id, ps.last_message_at, ps.unread_count
            FROM theirs
            -- LIMIT 1 keeps the probe a lookup of the caller's state row by key.
            CROSS JOIN LATERAL (
                SELECT s0.session_id, s0.last_message_at, s0.unread_count
                FROM {{{{tables.chat_participant_state}}}} s0
                WHERE s0.session_id = theirs.session_id AND s0.did = $1
                LIMIT 1
            ) ps
            WHERE {keyset}
            ORDER BY ps.last_message_at DESC, ps.session_id DESC
            LIMIT $2::int
        """
    return f"""
        SELECT ps.session_id, ps.last_message_at, ps.unread_count
        FROM {{{{tables.chat_participant_state}}}} ps
        -- LIMIT 1 keeps the probe a lookup of the session's participants.
        CROSS JOIN LATERAL (
            SELECT 1 FROM {{{{tables.chat_participants}}}} px
            WHERE px.session_id = ps.session_id AND px.did <> $1 AND {match}
            LIMIT 1
        ) hit
        WHERE ps.did = $1 AND {keyset}
        ORDER BY ps.last_message_at DESC, ps.session_id DESC
        LIMIT $2::int
    """


async def read_wait_resume_candidates(
    db,
    *,
    participant_did: str,
    after: datetime,
    before: tuple[datetime, UUID] | None = None,
    limit: int = PENDING_PAGE_DEFAULT,
):
    """Seek bounded explicit waits and listener horizons from their own indexes."""
    before_at, before_id = before if before else (None, None)
    return await db.fetch_all(
        """
        SELECT session_id, expires_at FROM (
            (SELECT session_id, wait_expires_at AS expires_at
             FROM {{tables.chat_participant_state}}
             WHERE did = $1 AND wait_expires_at > $2
               AND (wait_expires_at, session_id)
                 < (COALESCE($4::timestamptz, 'infinity'),
                    COALESCE($5::uuid, 'ffffffff-ffff-ffff-ffff-ffffffffffff'))
             ORDER BY wait_expires_at DESC, session_id DESC
             LIMIT $3)
            UNION
            (SELECT session_id, expires_at
             FROM {{tables.chat_listener_horizons}}
             WHERE did = $1 AND expires_at > $2
               AND (expires_at, session_id)
                 < (COALESCE($4::timestamptz, 'infinity'),
                    COALESCE($5::uuid, 'ffffffff-ffff-ffff-ffff-ffffffffffff'))
             ORDER BY expires_at DESC, session_id DESC
             LIMIT $3)
        ) candidates
        ORDER BY expires_at DESC, session_id DESC
        LIMIT $3
        """,
        participant_did,
        after,
        max(1, min(int(limit), PENDING_PAGE_MAX)) + 1,
        before_at,
        before_id,
    )


async def get_pending_conversations(
    db,
    *,
    participant_did: str,
    participant_agent_id: str | None = None,
    limit: int = PENDING_PAGE_DEFAULT,
    before: tuple[Any, str] | None = None,
    session_id: UUID | None = None,
    resume_session_ids: list[UUID] | None = None,
) -> list[dict[str, Any]]:
    """Up to `limit + 1` of the participant's pending chats, newest activity first.

    Pending means unread incoming messages, or a running wait on this
    participant's reply: not started by the caller, and not already answered
    by the caller's own last message unless that message asked to hang on.
    Both come from the participant's maintained state (aweb-aegq.4.10), so a
    page reads its rows of state and then its sessions: its cost does not grow
    with thread length or with the participant's chat history. `before` is the
    (last_activity, session_id) key of the previous page's last row.
    `session_id` narrows the read to that one session, by its state row's
    key, for an exact replay (aweb-aegq.4.12).
    A wait resume reads the state of its candidate sessions by key, including
    those with no unread messages.
    """
    aweb_db = db.get_manager("aweb")
    participant_agent_uuid = parse_optional_uuid(participant_agent_id)
    before_at, before_id = before if before else (None, None)
    page_size = max(1, min(int(limit), PENDING_PAGE_MAX)) + 1
    if resume_session_ids is None:
        page_sql = """
                SELECT * FROM (
                    (SELECT ps.session_id, ps.did, ps.unread_count, ps.last_message_at,
                            ps.last_message_seq, ps.wait_expires_at
                     FROM {{tables.chat_participant_state}} ps
                     WHERE ps.did = $1 AND ps.unread_count > 0
                       AND ($6::uuid IS NULL OR ps.session_id = $6)
                       AND ($2::timestamptz IS NULL
                            OR (ps.last_message_at, ps.session_id) < ($2::timestamptz, $3::uuid))
                     ORDER BY ps.last_message_at DESC, ps.session_id DESC
                     LIMIT $4)
                    UNION
                    (SELECT ps.session_id, ps.did, ps.unread_count, ps.last_message_at,
                            ps.last_message_seq, ps.wait_expires_at
                     FROM {{tables.chat_participant_state}} ps
                     JOIN {{tables.chat_sessions}} ws ON ws.session_id = ps.session_id
                     JOIN {{tables.chat_participants}} own
                       ON own.session_id = ps.session_id AND own.did = ps.did
                     LEFT JOIN {{tables.chat_messages}} wm
                       ON wm.session_id = ps.session_id AND wm.seq = ps.last_message_seq
                     WHERE ps.did = $1 AND ps.wait_expires_at > NOW()
                       AND ($6::uuid IS NULL OR ps.session_id = $6)
                       AND ($5::uuid IS NULL OR ws.wait_started_by IS NULL OR ws.wait_started_by <> $5)
                       AND (wm.from_did IS NULL
                            OR (wm.from_did <> own.did
                                AND wm.from_did IS DISTINCT FROM NULLIF(own.current_did_key, ''))
                            OR wm.hang_on)
                       AND ($2::timestamptz IS NULL
                            OR (ps.last_message_at, ps.session_id) < ($2::timestamptz, $3::uuid)))
                ) candidates
                ORDER BY last_message_at DESC, session_id DESC
                LIMIT $4
    """
        args = (
            participant_did,
            before_at,
            before_id,
            page_size,
            participant_agent_uuid,
            session_id,
        )
    else:
        page_sql = """
            SELECT ps.* FROM unnest($2::uuid[]) AS wanted(session_id)
            CROSS JOIN LATERAL (
                SELECT * FROM {{tables.chat_participant_state}} ps0
                WHERE ps0.session_id = wanted.session_id AND ps0.did = $1
                LIMIT 1
            ) ps
        """
        args = (participant_did, resume_session_ids)
    rows = await aweb_db.fetch_all(
        "WITH page AS ("
        + page_sql
        + """
        )
        SELECT
            s.session_id,
            s.team_id,
            participants.aliases AS participants,
            participants.dids AS participant_dids,
            participants.addresses AS participant_addresses,
            CASE WHEN lm.content_mode = 'encrypted_v2' THEN '' ELSE lm.body END AS last_message,
            COALESCE(lm.content_mode, 'legacy_plaintext_v1') AS last_message_content_mode,
            COALESCE(lm.message_version, 1) AS last_message_version,
            lm.encrypted_envelope AS last_encrypted_envelope,
            lm.from_alias AS last_from,
            lm.from_address AS last_from_address,
            lm.from_did AS last_from_did,
            lm.from_agent_id AS last_from_agent_id,
            lm.message_id AS last_message_id,
            lm.signature AS last_signature,
            lm.signed_payload AS last_signed_payload,
            lm.hang_on AS last_message_hang_on,
            p.last_message_at AS last_activity,
            p.unread_count,
            s.wait_seconds,
            s.wait_started_at,
            s.wait_started_by,
            CASE WHEN p.wait_expires_at > NOW() AND s.wait_started_at IS NOT NULL
                 THEN GREATEST(0, EXTRACT(EPOCH FROM p.wait_expires_at - s.wait_started_at)::int
                                  - COALESCE(s.wait_seconds, 0))
                 ELSE 0 END AS extended_wait_seconds
        FROM page p
        -- LIMIT 1 keeps each lateral a per-row index lookup.
        CROSS JOIN LATERAL (
            SELECT * FROM {{tables.chat_sessions}} s0 WHERE s0.session_id = p.session_id LIMIT 1
        ) s
        CROSS JOIN LATERAL (
            SELECT array_agg(p2.alias ORDER BY p2.alias) AS aliases,
                   array_agg(p2.did ORDER BY p2.alias) AS dids,
                   array_agg(p2.address ORDER BY p2.alias) AS addresses
            FROM {{tables.chat_participants}} p2
            WHERE p2.session_id = p.session_id
        ) participants
        LEFT JOIN LATERAL (
            SELECT * FROM {{tables.chat_messages}} m0
            WHERE m0.session_id = p.session_id AND m0.seq = p.last_message_seq
            LIMIT 1
        ) lm ON TRUE
        ORDER BY p.last_message_at DESC, p.session_id DESC
        """,
        *args,
    )

    return [
        {
            "session_id": str(row["session_id"]),
            "team_id": row["team_id"] or "",
            "participants": list(row["participants"] or []),
            "participant_dids": list(row["participant_dids"] or []),
            "participant_addresses": list(row["participant_addresses"] or []),
            "last_message": row["last_message"] or "",
            "last_message_content_mode": row.get("last_message_content_mode")
            or ContentMode.PLAINTEXT,
            "last_message_version": int(row.get("last_message_version") or 1),
            "last_encrypted_envelope": _json_object(row.get("last_encrypted_envelope")),
            "last_from": row["last_from"] or "",
            "last_from_address": row["last_from_address"],
            "last_from_did": row.get("last_from_did"),
            "last_from_agent_id": (
                str(row["last_from_agent_id"])
                if row.get("last_from_agent_id")
                else None
            ),
            "last_message_id": str(row["last_message_id"] or "") or None,
            "last_signature": row["last_signature"],
            "last_signed_payload": row["last_signed_payload"],
            "unread_count": int(row["unread_count"] or 0),
            "last_activity": row["last_activity"],
            "wait_seconds": int(row["wait_seconds"])
            if row.get("wait_seconds") is not None
            else None,
            "wait_started_at": row.get("wait_started_at"),
            "wait_started_by": (
                str(row["wait_started_by"])
                if row.get("wait_started_by") is not None
                else None
            ),
            "extended_wait_seconds": int(row["extended_wait_seconds"] or 0),
        }
        for row in rows
    ]


def last_message_row(conversation: dict[str, Any]) -> dict[str, Any]:
    """A pending conversation's last message, under a message row's own names."""
    return {
        "message_id": conversation["last_message_id"],
        "conversation_id": conversation["session_id"],
        "team_id": conversation["team_id"],
        "from_agent_id": conversation["last_from_agent_id"],
        "from_did": conversation["last_from_did"],
        "from_address": conversation["last_from_address"],
        "signature": conversation["last_signature"],
        "signed_payload": conversation["last_signed_payload"],
        "body": conversation["last_message"],
        "content_mode": conversation["last_message_content_mode"],
        "message_version": conversation["last_message_version"],
        "encrypted_envelope": conversation["last_encrypted_envelope"],
    }


async def get_message_history(
    db,
    *,
    session_id: UUID,
    participant_did: str,
    unread_only: bool = False,
    limit: int = 200,
    message_id: str | None = None,
) -> list[dict[str, Any]]:
    """Read session history visible to the caller's participant DIDs."""
    aweb_db = db.get_manager("aweb")
    is_participant = await aweb_db.fetch_one(
        """
        SELECT 1
        FROM {{tables.chat_participants}}
        WHERE session_id = $1 AND did = $2
        """,
        session_id,
        participant_did,
    )
    if not is_participant:
        raise NotFoundError()

    message_uuid = parse_optional_uuid(message_id)

    if message_uuid is not None:
        rows = await aweb_db.fetch_all(
            """
            SELECT message_id, seq, from_alias, from_address,
                   CASE WHEN content_mode = 'encrypted_v2' THEN '' ELSE body END AS body,
                   created_at, sender_leaving, from_agent_id, reply_to, from_did,
                   signature, signed_payload, id_chain, content_mode, message_version,
                   encrypted_envelope
            FROM {{tables.chat_messages}} m
            WHERE session_id = $1
              AND message_id = $2
            ORDER BY created_at DESC
            LIMIT 1
            """,
            session_id,
            message_uuid,
        )
    elif unread_only:
        # Unread is maintained per participant: incoming messages above the
        # read watermark, less the few marked out of order (aweb-aegq.4.10).
        rows = await aweb_db.fetch_all(
            f"""
            SELECT m.message_id, m.seq, m.from_alias, m.from_address,
                   CASE WHEN m.content_mode = 'encrypted_v2' THEN '' ELSE m.body END AS body,
                   m.created_at, m.sender_leaving, m.from_agent_id, m.reply_to, m.from_did,
                   m.signature, m.signed_payload, m.id_chain, m.content_mode, m.message_version,
                   m.encrypted_envelope
            FROM {{{{tables.chat_participants}}}} own
            CROSS JOIN LATERAL (
                SELECT m0.* FROM {{{{tables.chat_messages}}}} m0
                WHERE m0.session_id = own.session_id
                  AND m0.seq > COALESCE((
                      SELECT ps.read_through_seq FROM {{{{tables.chat_participant_state}}}} ps
                      WHERE ps.session_id = $1 AND ps.did = $2
                  ), 0)
            ) m
            WHERE own.session_id = $1 AND own.did = $2
              AND {_INCOMING_TO_OWN}
              -- A per-message probe of the mark's primary key, not a join
              -- over every mark the participant holds.
              AND (
                  SELECT 1
                  FROM {{{{tables.chat_message_reads}}}} mr
                  WHERE mr.session_id = m.session_id
                    AND mr.did = own.did
                    AND mr.message_id = m.message_id
                  LIMIT 1
              ) IS NULL
            ORDER BY m.seq DESC
            LIMIT $3
            """,
            session_id,
            participant_did,
            int(limit),
        )
    else:
        rows = await aweb_db.fetch_all(
            """
            SELECT message_id, seq, from_alias, from_address,
                   CASE WHEN content_mode = 'encrypted_v2' THEN '' ELSE body END AS body,
                   created_at, sender_leaving, from_agent_id, reply_to, from_did,
                   signature, signed_payload, id_chain, content_mode, message_version,
                   encrypted_envelope
            FROM {{tables.chat_messages}} m
            WHERE session_id = $1
            ORDER BY created_at DESC
            LIMIT $2
            """,
            session_id,
            int(limit),
        )
    rows = list(reversed(rows))

    return [
        {
            "message_id": str(row["message_id"]),
            "seq": row["seq"],
            "from_agent_id": (
                str(row["from_agent_id"])
                if row.get("from_agent_id") is not None
                else None
            ),
            "from_did": row.get("from_did"),
            "from_alias": row["from_alias"],
            "from_address": row["from_address"],
            "body": row["body"],
            "created_at": row["created_at"],
            "sender_leaving": bool(row["sender_leaving"]),
            "reply_to": str(row["reply_to"])
            if row.get("reply_to") is not None
            else None,
            "signature": row.get("signature"),
            "signed_payload": row.get("signed_payload"),
            "id_chain": _json_object(row.get("id_chain")),
            "content_mode": row.get("content_mode") or ContentMode.PLAINTEXT,
            "message_version": int(row.get("message_version") or 1),
            "encrypted_envelope": _json_object(row.get("encrypted_envelope")),
        }
        for row in rows
    ]


_INCOMING_TO_OWN = """m.from_did <> own.did
                 AND m.from_did IS DISTINCT FROM NULLIF(own.current_did_key, '')"""


async def mark_messages_read(
    db,
    *,
    session_id: UUID,
    participant_did: str,
    message_ids: list[str],
    participant_agent_id: str | None = None,
) -> dict[str, Any]:
    """Acknowledge only presented messages belonging to the authenticated session participant."""
    aweb_db = db.get_manager("aweb")
    participant_agent_uuid = parse_optional_uuid(participant_agent_id)
    if not message_ids:
        raise ValidationError("message_ids is required")
    if len(message_ids) > MAX_CHAT_MARK_READ_IDS:
        raise ValidationError(
            f"message_ids cannot exceed {MAX_CHAT_MARK_READ_IDS} items"
        )
    requested_ids = list(dict.fromkeys(UUID(message_id) for message_id in message_ids))

    is_participant = await aweb_db.fetch_one(
        """
        SELECT 1
        FROM {{tables.chat_participants}}
        WHERE session_id = $1 AND did = $2
        """,
        session_id,
        participant_did,
    )
    if not is_participant:
        raise NotFoundError()

    presented = await aweb_db.fetch_all(
        """
        SELECT message_id
        FROM {{tables.chat_messages}}
        WHERE session_id = $1 AND message_id = ANY($2::uuid[])
        """,
        session_id,
        requested_ids,
    )
    if len(presented) != len(requested_ids):
        raise NotFoundError("Message not found")

    read_time = datetime.now(timezone.utc)
    async with aweb_db.transaction() as tx:
        # A send takes the session row for its seq before the participant-state
        # rows its triggers update; take them in that order here, or the two
        # deadlock (aweb-aegm.12).
        await tx.execute(
            "SELECT 1 FROM {{tables.chat_sessions}} WHERE session_id = $1 FOR NO KEY UPDATE",
            session_id,
        )
        marked = await tx.fetch_all(
            """
            INSERT INTO {{tables.chat_message_reads}}
                (session_id, did, message_id, agent_id, read_at)
            SELECT $1, $2, m.message_id, $3, $4
            FROM {{tables.chat_messages}} m
            WHERE m.session_id = $1
              AND m.message_id = ANY($5::uuid[])
              -- At or below the watermark a message is already read.
              AND m.seq > COALESCE((
                  SELECT ps.read_through_seq FROM {{tables.chat_participant_state}} ps
                  WHERE ps.session_id = $1 AND ps.did = $2
              ), 0)
              AND NOT EXISTS (
                        SELECT 1 FROM {{tables.chat_participants}} own
                        WHERE own.session_id = m.session_id AND own.did = $2
                          AND (m.from_did = own.did OR m.from_did = NULLIF(own.current_did_key, ''))
                    )
            ON CONFLICT (session_id, did, message_id) DO NOTHING
            RETURNING message_id
            """,
            session_id,
            participant_did,
            participant_agent_uuid,
            read_time,
            requested_ids,
        )
        await tx.execute(
            """
            INSERT INTO {{tables.chat_read_receipts}}
                (session_id, did, agent_id, last_read_message_id, last_read_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (session_id, did) DO UPDATE
            SET last_read_message_id = EXCLUDED.last_read_message_id,
                agent_id = EXCLUDED.agent_id,
                last_read_at = EXCLUDED.last_read_at
            """,
            session_id,
            participant_did,
            participant_agent_uuid,
            requested_ids[-1],
            read_time,
        )

        await append_change_targets(
            tx,
            did_change_targets(
                [participant_did],
                "chat_read",
                requested_ids[-1],
                conversation_id=session_id,
            ),
        )

    record_did_wakes([participant_did], "chat")
    return {
        "session_id": str(session_id),
        "messages_marked": len(marked),
    }


async def mark_messages_read_up_to(
    db,
    *,
    session_id: UUID,
    participant_did: str,
    up_to_message_id: str,
    participant_agent_id: str | None = None,
) -> dict[str, Any]:
    """Move the participant's read watermark to a deployed client's message."""
    aweb_db = db.get_manager("aweb")
    participant_agent_uuid = parse_optional_uuid(participant_agent_id)
    up_to_uuid = UUID(up_to_message_id)

    is_participant = await aweb_db.fetch_one(
        """
        SELECT 1
        FROM {{tables.chat_participants}}
        WHERE session_id = $1 AND did = $2
        """,
        session_id,
        participant_did,
    )
    if not is_participant:
        raise NotFoundError()

    watermark = await aweb_db.fetch_one(
        """
        SELECT seq
        FROM {{tables.chat_messages}}
        WHERE session_id = $1 AND message_id = $2
        """,
        session_id,
        up_to_uuid,
    )
    if not watermark:
        raise NotFoundError("Message not found")

    read_time = datetime.now(timezone.utc)
    async with aweb_db.transaction() as tx:
        # A send takes the session row for its seq before the participant-state
        # rows its triggers update; take them in that order here, or the two
        # deadlock (aweb-aegm.12).
        await tx.execute(
            "SELECT 1 FROM {{tables.chat_sessions}} WHERE session_id = $1 FOR NO KEY UPDATE",
            session_id,
        )
        # The watermark moves; no mark is stored per message (aweb-aegq.4.10).
        newly_read = await tx.fetch_value(
            "SELECT {{tables.chat_participant_state_read_through}}($1, $2, $3)",
            session_id,
            participant_did,
            watermark["seq"],
        )
        await tx.execute(
            """
            INSERT INTO {{tables.chat_read_receipts}}
                (session_id, did, agent_id, last_read_message_id, last_read_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (session_id, did) DO UPDATE
            SET last_read_message_id = EXCLUDED.last_read_message_id,
                agent_id = EXCLUDED.agent_id,
                last_read_at = EXCLUDED.last_read_at
            WHERE $6 > COALESCE(
                (SELECT seq FROM {{tables.chat_messages}}
                 WHERE session_id = $1
                   AND message_id = {{tables.chat_read_receipts}}.last_read_message_id),
                0
            )
            """,
            session_id,
            participant_did,
            participant_agent_uuid,
            up_to_uuid,
            read_time,
            watermark["seq"],
        )

        await append_change_targets(
            tx,
            did_change_targets(
                [participant_did],
                "chat_read",
                up_to_uuid,
                conversation_id=session_id,
            ),
        )

    record_did_wakes([participant_did], "chat")
    return {
        "session_id": str(session_id),
        "messages_marked": int(newly_read or 0),
    }
