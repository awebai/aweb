from __future__ import annotations
from aweb.messaging.conversation_index import (
    CONVERSATION_BY_ID_SQL,
    CONVERSATION_PAGE_SQL,
)
from aweb.messaging.thread_evidence import thread_state_evidence
from aweb.messaging.thread_lines import (
    FROM_PERSON,
    READ_RECEIPT,
    TURN_END,
    UNKNOWN_ACT,
    thread_facts,
    thread_line_rows,
)
from aweb.messaging.thread_notices import UNREAD_MAIL_SQL
from aweb.messaging.thread_team import current_teams

import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Security
from pydantic import (
    BaseModel,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
)

from awid.pagination import decode_cursor, encode_cursor
from aweb.auth_context import GRANT_SCOPE_ANY
from aweb.identity_auth_deps import participant_dids
from aweb.deps import get_db
from aweb.identity_auth_deps import MessagingAuth, get_messaging_auth
from aweb.identity_metadata import native_participant_reference
from aweb.routes.messages import InboxMessage, _inbox_response_from_rows

router = APIRouter(prefix="/v1/conversations", tags=["aweb-conversations"])


class ParticipantDetail(BaseModel):
    participant_ref: dict[str, str] | None = None
    alias: str
    address: str | None = None


class NewestMail(BaseModel):
    message_id: str
    created_at: str


class NewestFromPerson(NewestMail):
    act: str | None = None


class NewestReadReceipt(NewestMail):
    answers: str


# What an item carries for a reader that verifies signatures.
EVIDENCE_FIELDS = (
    "state_evidence",
    "thread_lines",
    "first_message_at",
    "newest_from_person",
    "newest_turn_end",
    "newest_read_receipt",
    "unknown_act",
)


class ConversationItem(BaseModel):
    conversation_type: str  # "mail" or "chat"
    conversation_id: str | None = None
    legacy_message_id: str | None = None
    status: str = "active"
    participants: list[str]
    participant_dids: list[str] = Field(default_factory=list)
    participant_addresses: list[str] = Field(default_factory=list)
    participant_details: list[ParticipantDetail] = Field(default_factory=list)
    subject: str
    title: str = ""
    first_message_id: str | None = None
    # For the MCP reader, which says whose the shown words are; not on the wire.
    last_message_id: str | None = Field(default=None, exclude=True)
    last_message_at: str
    last_message_from: str
    last_message_preview: str
    unread_count: int
    # The stored mails that hold a mail thread's state, in its order, for
    # the reader to verify and fold. None: read the thread instead.
    state_evidence: list[InboxMessage] | None = None
    # The newest quiet line of each key whose newest line holds, in the
    # thread's order, for the reader to verify and fold. None: not asked.
    thread_lines: list[InboxMessage] | None = None
    # The service's own word, unsigned, on what waits in a thread of a person
    # and an agent (docs/mail-and-chat.md). None: no such mail, or not asked.
    first_message_at: str | None = None
    newest_from_person: NewestFromPerson | None = None
    newest_turn_end: NewestMail | None = None
    newest_read_receipt: NewestReadReceipt | None = None
    # The thread holds an act that this service does not know: read the thread.
    unknown_act: bool | None = None
    # The team a mail thread was started in, None when the caller is no current
    # member of it. Not on the wire while that is not known, or not asked.
    team_id: str | None = None

    @model_serializer(mode="wrap")
    def _without_an_unknown_team(self, handler: SerializerFunctionWrapHandler):
        item = handler(self)
        if "team_id" not in self.model_fields_set:
            item.pop("team_id", None)
        return item


class ConversationsResponse(BaseModel):
    conversations: list[ConversationItem]
    next_cursor: str | None
    # Quiet thread lines are already out of unread_count and the last line.
    quiet_lines_excluded: bool = True


def _conversation_label(alias: str | None, did: str | None) -> str:
    alias_value = (alias or "").strip()
    if alias_value:
        return alias_value
    return (did or "").strip()


def _dedupe_labels(values: list[str]) -> list[str]:
    labels: list[str] = []
    for value in values:
        value = (value or "").strip()
        if value and value not in labels:
            labels.append(value)
    return labels


def _grant_conversation_scope_allowed(
    auth: MessagingAuth, requested_type: str | None
) -> None:
    if auth.grant is None:
        return
    scopes = {scope.strip() for scope in auth.grant.scopes if scope.strip()}
    if requested_type == "mail":
        required = {"mail.read"}
    elif requested_type == "chat":
        required = {"chat.read"}
    else:
        required = {"mail.read", "chat.read"}
    if not required.issubset(scopes):
        raise HTTPException(status_code=403, detail="outside grant scope")


async def require_mail_thread_peer_for_auth(
    db,
    auth: MessagingAuth,
    *,
    conversation_id: str | UUID,
    peer_did: str,
) -> None:
    """Require canonical caller and exact native peer in this mail thread.

    The embedder authenticates the caller. This read-only check does not select
    recipients or establish peer kind, and remains valid for historical threads.
    """
    _grant_conversation_scope_allowed(auth, "mail")
    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(401, "Authenticated identity is missing a routing DID")
    try:
        conversation_uuid = UUID(str(conversation_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(422, "Invalid conversation_id format") from exc
    if native_participant_reference(peer_did) is None:
        raise HTTPException(422, "peer_did must be a native DID")
    exists = await db.get_manager("aweb").fetch_val(
        """
        SELECT EXISTS (
            SELECT 1 FROM {{tables.conversations}} c
            JOIN {{tables.conversation_participants}} own
              ON own.conversation_id = c.conversation_id
            JOIN {{tables.conversation_participants}} peer
              ON peer.conversation_id = c.conversation_id
            WHERE c.conversation_id = $1 AND c.conversation_type = 'mail'
              AND own.did = ANY($2::text[]) AND peer.did = $3
        )
        """,
        conversation_uuid,
        actor_dids,
        peer_did,
    )
    if not exists:
        raise HTTPException(404, "Mail thread not found")


def _participant_detail(
    did: str | None, alias: str | None, address: str | None = None
) -> ParticipantDetail:
    return ParticipantDetail(
        participant_ref=native_participant_reference(str(did or "")),
        alias=str(alias or ""),
        address=str(address or "").strip() or None,
    )


def _index_boundary(
    cursor: str | None, scope: dict
) -> tuple[datetime | None, str | None]:
    if not cursor:
        return None, None
    try:
        data = decode_cursor(cursor)
        if (
            not data
            or data.get("kind") != "conversation_index"
            or data.get("scope") != scope
        ):
            raise ValueError("Cursor scope mismatch")
        at = datetime.fromisoformat(data["last_message_at"])
        if at.tzinfo is None:
            raise ValueError("Cursor timestamp must have a timezone")
        key = data["key"]
        parts = key.split(":")
        if not (
            (len(parts) == 2 and parts[0] in {"mail", "chat"})
            or (len(parts) == 3 and parts[:2] == ["mail", "legacy"])
        ):
            raise ValueError("Invalid row key")
        if str(UUID(parts[-1])) != parts[-1]:
            raise ValueError("Invalid row ID")
        return at.astimezone(timezone.utc), key
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise HTTPException(
            400, "Invalid conversation cursor; start from the first page"
        ) from exc


class PeerUnreadCount(BaseModel):
    participant_did: str
    unread_count: int


class UnreadCountsResponse(BaseModel):
    counts: list[PeerUnreadCount]


@router.get("/unread-counts", response_model=UnreadCountsResponse)
async def unread_counts(
    participant_did: list[str] = Query(..., min_length=1, max_length=100),
    conversation_type: str = Query("mail"),
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.read"]),
) -> UnreadCountsResponse:
    if conversation_type != "mail":
        raise HTTPException(422, "conversation_type must be mail")
    if any(native_participant_reference(did) is None for did in participant_did):
        raise HTTPException(422, "participant_did must be a native DID")
    _grant_conversation_scope_allowed(auth, "mail")
    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(401, "Authenticated identity is missing a routing DID")
    peers = list(dict.fromkeys(participant_did))
    rows = await db.get_manager("aweb").fetch_all(
        f"""
        SELECT peer.did AS participant_did,
               threads.unread_count + legacy.unread_count AS unread_count
        FROM unnest($2::text[]) AS peer(did)
        CROSS JOIN LATERAL (
            SELECT COALESCE(SUM(own.unread_count), 0)::bigint AS unread_count
            FROM {{{{tables.conversation_participants}}}} member
            JOIN {{{{tables.conversation_participants}}}} own USING (conversation_id)
            WHERE member.did = peer.did AND own.did = ANY($1::text[])
              AND own.unread_count > 0
        ) threads
        CROSS JOIN LATERAL (
            SELECT COUNT(*) AS unread_count
            FROM {{{{tables.messages}}}} m
            WHERE m.conversation_id IS NULL AND m.from_did = peer.did
              AND m.to_did = ANY($1::text[]) AND m.from_did <> ALL($1::text[])
              AND {UNREAD_MAIL_SQL}
        ) legacy
        """,
        actor_dids,
        peers,
    )
    counts = {row["participant_did"]: row["unread_count"] for row in rows}
    return UnreadCountsResponse(
        counts=[
            PeerUnreadCount(participant_did=did, unread_count=counts[did])
            for did in peers
        ]
    )


@router.get("", response_model=ConversationsResponse)
async def list_conversations(
    request: Request,
    cursor: str | None = Query(None),
    limit: int = Query(50, ge=1, le=100),
    conversation_type: str | None = Query(None),
    participant_did: str | None = Query(None),
    participant_address: str | None = Query(None),
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=[GRANT_SCOPE_ANY]),
) -> ConversationsResponse:
    return await list_conversations_for_auth(
        db,
        auth,
        request=request,
        state_evidence=True,
        cursor=cursor,
        limit=limit,
        conversation_type=conversation_type,
        participant_did=participant_did,
        participant_address=participant_address,
    )


async def list_conversations_for_auth(
    db,
    auth: MessagingAuth,
    *,
    request: Request | None = None,
    state_evidence: bool = False,
    cursor: str | None = None,
    limit: int = 50,
    conversation_type: str | None = None,
    participant_did: str | None = None,
    participant_address: str | None = None,
) -> ConversationsResponse:
    """The participant-scoped index shared by HTTP and MCP; never marks mail read."""
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    aweb_db = db.get_manager("aweb")
    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    requested_type = (conversation_type or "").strip().lower() or None
    if requested_type is not None and requested_type not in {"mail", "chat"}:
        raise HTTPException(
            status_code=422, detail="conversation_type must be mail or chat"
        )
    _grant_conversation_scope_allowed(auth, requested_type)
    target_did = (participant_did or "").strip() or None
    target_address = (participant_address or "").strip() or None
    cursor_scope = {
        "actor_dids": sorted(actor_dids),
        "conversation_type": requested_type,
        "participant_did": target_did,
        "participant_address": target_address,
    }
    cursor_dt, cursor_key = _index_boundary(cursor, cursor_scope)

    rows = await aweb_db.fetch_all(
        CONVERSATION_PAGE_SQL,
        actor_dids,
        target_did,
        target_address,
        cursor_dt,
        cursor_key,
        limit,
        requested_type,
    )
    result = await _conversation_items(db, request, actor_dids[0], rows, state_evidence)

    next_cursor = None
    if rows and rows[-1]["has_more"]:
        last = rows[-1]
        next_cursor = encode_cursor(
            {
                "kind": "conversation_index",
                "scope": cursor_scope,
                "last_message_at": last["created_at"].isoformat(),
                "key": last["cursor_key"],
            }
        )
    return ConversationsResponse(conversations=result, next_cursor=next_cursor)


CONVERSATION_NOT_FOUND = {"code": "conversation_not_found"}


@router.get("/{conversation_id}", response_model=ConversationItem)
async def get_conversation(
    conversation_id: str,
    request: Request,
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=[GRANT_SCOPE_ANY]),
) -> ConversationItem:
    return await get_conversation_for_auth(
        db, auth, conversation_id, request=request, state_evidence=True
    )


async def get_conversation_for_auth(
    db,
    auth: MessagingAuth,
    conversation_id: str,
    *,
    request: Request | None = None,
    state_evidence: bool = False,
) -> ConversationItem:
    """One caller's item by its conversation, chat session or legacy message ID.

    The list's item, by key. An unknown ID, one the caller is no participant
    of, and one a grant may not read all get the same 404: none says which.
    """
    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )
    try:
        key = UUID(conversation_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=CONVERSATION_NOT_FOUND) from exc
    rows = await db.get_manager("aweb").fetch_all(
        CONVERSATION_BY_ID_SQL, actor_dids, key
    )
    row = rows[0] if len(rows) == 1 else None
    if row is not None and auth.grant is not None:
        scopes = {scope.strip() for scope in auth.grant.scopes}
        if ("chat.read" if row["kind"] == "chat" else "mail.read") not in scopes:
            row = None
    if row is None:
        raise HTTPException(status_code=404, detail=CONVERSATION_NOT_FOUND)
    (item,) = await _conversation_items(
        db, request, actor_dids[0], [row], state_evidence
    )
    return item


def _thread_facts(row, facts: Mapping[str, Any]) -> dict[str, Any]:
    """The item's fields of thread_lines.thread_facts."""

    def newest(model, key: str, detail: str | None = None):
        fact = facts.get(key)
        # An encrypted mail can be any of them.
        if fact is None or row["state_opaque"]:
            return None
        return model(
            message_id=str(fact["message_id"]),
            created_at=fact["created_at"].isoformat(),
            **({detail: fact["detail"]} if detail else {}),
        )

    return {
        "first_message_at": row["first_message_at"].isoformat(),
        "newest_from_person": newest(NewestFromPerson, FROM_PERSON, "act"),
        "newest_turn_end": newest(NewestMail, TURN_END),
        "newest_read_receipt": newest(NewestReadReceipt, READ_RECEIPT, "answers"),
        "unknown_act": UNKNOWN_ACT in facts,
    }


async def _conversation_items(
    db, request: Request | None, viewer_did: str, rows, state_evidence: bool
) -> list[ConversationItem]:
    """The items of page rows; the list and the read by id share them."""
    aweb_db = db.get_manager("aweb")
    mail_ids = [row["row_id"] for row in rows if row["kind"] == "mail"]
    mail_participants: dict[UUID, list[Mapping[str, Any]]] = {}
    if mail_ids:
        participants = await aweb_db.fetch_all(
            """
            SELECT conversation_id, did, alias, address
            FROM {{tables.conversation_participants}}
            WHERE conversation_id = ANY($1::uuid[])
            ORDER BY conversation_id, alias, did
            """,
            mail_ids,
        )
        for participant in participants:
            mail_participants.setdefault(participant["conversation_id"], []).append(
                participant
            )

    # Only a reader that verifies signatures asks for the evidence.
    threads = [row for row in rows if state_evidence and row["kind"] == "mail"]
    evidence_rows = await thread_state_evidence(aweb_db, threads)
    line_rows = await thread_line_rows(aweb_db, threads)
    facts_of = await thread_facts(aweb_db, threads)
    in_team = await current_teams(
        request, db, viewer_did, (row["team_id"] for row in threads if row["team_id"])
    )
    evidence_mails = {
        mail.message_id: mail
        for mail in (
            await _inbox_response_from_rows(
                request,
                db,
                [
                    mail
                    for mails in (*evidence_rows.values(), *line_rows.values())
                    for mail in mails or []
                ],
            )
        ).messages
    }

    result = []
    for row in rows:
        kind = row["kind"]
        evidence = evidence_rows.get(row["row_id"]) if kind == "mail" else None
        lines = line_rows.get(row["row_id"]) if kind == "mail" else None
        if kind == "chat":
            details = row["participant_details"]
            if isinstance(details, str):
                details = json.loads(details)
            participants = [
                _conversation_label(alias, did)
                for alias, did in zip(
                    row["participants"], row["participant_dids"], strict=True
                )
            ]
            participant_dids_list = row["participant_dids"]
            participant_addresses = row["participant_addresses"]
        elif kind == "mail":
            details = mail_participants.get(row["row_id"], [])
            participants = [_conversation_label(p["alias"], p["did"]) for p in details]
            participant_dids_list = [p["did"] for p in details]
            participant_addresses = [p["address"] for p in details]
        else:
            details = [
                {
                    "did": row["from_did"],
                    "alias": row["from_alias"],
                    "address": row["from_address"],
                },
                {"did": row["to_did"], "alias": row["to_alias"], "address": None},
            ]
            participants = row["participants"]
            participant_dids_list = []
            participant_addresses = []

        team = {}
        if kind == "mail" and state_evidence:
            if not row["team_id"]:
                team = {"team_id": None}
            elif row["team_id"] in in_team:
                team = {"team_id": row["team_id"] if in_team[row["team_id"]] else None}

        facts = {}
        if kind == "mail" and state_evidence:
            facts = _thread_facts(row, facts_of[row["row_id"]])

        result.append(
            ConversationItem(
                **team,
                **facts,
                conversation_type="chat" if kind == "chat" else "mail",
                conversation_id=None if kind == "legacy" else str(row["row_id"]),
                legacy_message_id=str(row["row_id"]) if kind == "legacy" else None,
                status="active" if kind == "chat" else (row["status"] or "legacy"),
                participants=_dedupe_labels(participants or []),
                participant_dids=_dedupe_labels(participant_dids_list or []),
                participant_addresses=_dedupe_labels(participant_addresses or []),
                participant_details=[
                    _participant_detail(p["did"], p["alias"], p["address"])
                    for p in details
                ],
                subject=row["subject"] or "",
                title=row["title"] or "",
                first_message_id=str(row["first_message_id"])
                if kind != "chat"
                else None,
                last_message_id=str(row["message_id"]) if kind != "chat" else None,
                last_message_at=row["created_at"].isoformat(),
                last_message_from=_conversation_label(
                    row["from_alias"], row["from_did"]
                ),
                last_message_preview=row["preview"] or "",
                unread_count=row["unread_count"],
                state_evidence=None
                if evidence is None
                else [evidence_mails[str(mail["message_id"])] for mail in evidence],
                thread_lines=None
                if lines is None
                else [evidence_mails[str(mail["message_id"])] for mail in lines],
            )
        )
    return result
