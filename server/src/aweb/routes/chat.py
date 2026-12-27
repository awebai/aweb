from __future__ import annotations


from aweb.messaging.replacement_announcements import announcements_by_message
from aweb.messaging.kinds import SESSION_HOLDS_ENCRYPTED_CHAT_SQL, ContentMode

from aweb.messaging.chat_models import CreateSessionRequest as CreateSessionRequest
from aweb.messaging.chat_models import SendMessageRequest as SendMessageRequest
from aweb.client_address import request_client_address
from aweb.agent_wake import agent_wake_publisher

from aweb.attachment_service import (
    prepare_attachment_send,
    attachment_references_by_message,
)

from aweb.messaging.sender_membership import sender_memberships
from aweb.identity_metadata import native_participant_reference

import anyio
import asyncio
import base64
import json
import logging
import time
from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from collections.abc import Mapping
from typing import Any, AsyncIterator
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Security
from fastapi.responses import StreamingResponse
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from redis.asyncio.client import PubSub
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError

from aweb.deps import get_db, get_redis
from aweb.events import chat_session_channel_name
from aweb.reconnect import ReconnectBackoff
from aweb.redis_subscriptions import open_subscription, release_subscription
from aweb.identity_metadata import (
    lookup_identity_metadata_by_did,
    routable_chat_address,
)
from aweb.id_chain_auth import stored_id_chain
from aweb.messaging.chat_send import (
    _address_from_alias,
    _parse_timestamp,
    _target_did,
    resolve_actor_agent,
    resolve_chat_targets,
    send_chat,
)
from aweb.messaging.runtime import messaging_runtime
from aweb.messaging.sender_address import stored_sender_address
from aweb.identity_auth_deps import participant_dids
from aweb.identity_auth_deps import MessagingAuth, get_messaging_auth
from aweb.messaging.chat import (
    HANG_ON_EXTENSION_SECONDS,
    MAX_CHAT_MARK_READ_IDS,
    PENDING_PAGE_DEFAULT,
    PENDING_PAGE_MAX,
    get_message_history,
    get_pending_conversations,
    json_object,
    parse_participant_filter,
    participant_lookup_page_sql,
    resolve_session_actor_did,
    wake_chat_session_participants,
)
from aweb.messaging.chat_read import mark_chat_read
from aweb.messaging.mail_summary import mail_unread_total_sql
from aweb.messaging.contacts import (
    get_contact_addresses,
    is_address_in_contacts,
)
from aweb.messaging.messages import utc_iso as _utc_iso
from aweb.messaging.verification import verified_signed_recipient_fields
from aweb.messaging.waiting import (
    get_waiting_agents,
    get_waiting_agents_by_session,
    register_session_waiting,
    register_waiting,
    unregister_waiting,
)
from aweb.grant_streams import (
    STREAM_AUTHORITY_RECHECK_SECONDS,
    clamp_deadline_to_grant,
    grant_expiry_reason,
    grant_terminal_reason,
    grant_terminal_sse,
    require_valid_stream_grant,
)
from aweb.service_errors import RESOURCE_NOT_FOUND_DETAIL

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/chat", tags=["aweb-chat"])

MAX_CHAT_STREAM_DURATION = 300
CHAT_STREAM_FALLBACK_POLL_SECONDS = 2.0
CHAT_STREAM_PAGE_SIZE = 200
CHAT_STREAM_KEEPALIVE_SECONDS = 30.0


def _parse_uuid(value: str, *, field: str) -> str:
    try:
        return str(UUID(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid {field} format") from exc


def _parse_deadline(value: str) -> datetime:
    return _parse_timestamp(value, "deadline")


def _actor_dids(auth: MessagingAuth) -> list[str]:
    return participant_dids(auth)


def _chat_to_address(participant_rows: list[dict[str, Any]], *, from_did: str) -> str:
    refs = [
        (row.get("address") or row["alias"])
        for row in participant_rows
        if (row.get("did") or "").strip() != from_did
    ]
    refs.sort()
    return ",".join(refs)


def _group_participants_by_session(
    participant_rows: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in participant_rows:
        grouped[str(row["session_id"])].append(dict(row))
    return grouped


async def _lookup_addresses_by_did(db, dids: list[str]) -> dict[str, str]:
    metadata = await lookup_identity_metadata_by_did(db, dids)
    result: dict[str, str] = {}
    for did, meta in metadata.items():
        address = (meta.get("address") or "").strip()
        if address:
            result[did] = address
    return result


async def _targets_left(db, *, session_id: UUID, target_dids: list[str]) -> list[str]:
    if not target_dids:
        return []
    aweb_db = db.get_manager("aweb")
    rows = await aweb_db.fetch_all(
        """
        SELECT DISTINCT ON (from_did) from_did, sender_leaving
        FROM {{tables.chat_messages}}
        WHERE session_id = $1 AND from_did = ANY($2::text[])
        ORDER BY from_did, created_at DESC
        """,
        session_id,
        target_dids,
    )
    left_dids = {str(row["from_did"]) for row in rows if row.get("sender_leaving")}
    if not left_dids:
        return []
    part_rows = await aweb_db.fetch_all(
        """
        SELECT did, alias
        FROM {{tables.chat_participants}}
        WHERE session_id = $1 AND did = ANY($2::text[])
        """,
        session_id,
        list(left_dids),
    )
    return [row["alias"] for row in part_rows]


class CreateSessionParticipant(BaseModel):
    participant_ref: dict[str, str] | None = None
    did: str
    alias: str
    agent_id: str | None = None
    address: str | None = None


class CreateSessionResponse(BaseModel):
    session_id: str
    conversation_id: str
    message_id: str
    participants: list[CreateSessionParticipant]
    sse_url: str
    targets_connected: list[str]
    targets_left: list[str]


async def _create_session_response(
    db,
    redis,
    *,
    session_id: UUID,
    message_id: str,
    target_dids: list[str],
    participants_rows: list[dict[str, Any]] | None = None,
) -> CreateSessionResponse:
    """Project the sent message and current session without repeating effects.

    ``participants_rows`` are the session's participants when the send already
    read them; without them they are read here.
    """
    if participants_rows is None:
        aweb_db = db.get_manager("aweb")
        participants_rows = await aweb_db.fetch_all(
            """
            SELECT did, alias, address
            FROM {{tables.chat_participants}}
            WHERE session_id = $1
            ORDER BY alias ASC
            """,
            session_id,
        )
    participant_address_map = await _lookup_addresses_by_did(
        db,
        [(row.get("did") or "").strip() for row in participants_rows],
    )

    targets_left = await _targets_left(
        db, session_id=session_id, target_dids=target_dids
    )
    waiting_dids = await get_waiting_agents(redis, str(session_id), target_dids)
    waiting_set = set(waiting_dids)
    targets_connected = [
        row["alias"]
        for row in participants_rows
        if (row.get("did") or "").strip() in waiting_set
        and (row.get("did") or "").strip() in set(target_dids)
    ]

    return CreateSessionResponse(
        session_id=str(session_id),
        conversation_id=str(session_id),
        message_id=message_id,
        participants=[
            {
                "participant_ref": native_participant_reference(row["did"]),
                "did": str(row["did"]),
                "alias": row["alias"],
                "address": participant_address_map.get((row.get("did") or "").strip())
                or (row.get("address") or "").strip()
                or _address_from_alias(row.get("alias"))
                or None,
            }
            for row in participants_rows
        ],
        sse_url=f"/v1/chat/sessions/{session_id}/stream",
        targets_connected=targets_connected,
        targets_left=targets_left,
    )


@router.post("/sessions", response_model=CreateSessionResponse)
async def create_or_send(
    request: Request,
    payload: CreateSessionRequest,
    db=Depends(get_db),
    redis=Depends(get_redis),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.send"]),
):
    attachment_context = prepare_attachment_send(
        getattr(request.app.state, "attachment_backend", None),
        payload,
        auth,
    )
    if attachment_context is not None:
        with attachment_context:
            return await create_or_send(request, payload, db=db, redis=redis, auth=auth)
    runtime = messaging_runtime(
        request.app.state,
        source_ip=request_client_address(request),
        standing_request=request,
    )
    sender = replace(
        auth, id_chain=getattr(getattr(request, "state", None), "id_chain", None)
    )
    target = await resolve_chat_targets(
        db,
        sender,
        payload,
        runtime,
        source=request_client_address(request),
    )
    target_dids = sorted(
        {_target_did(row) for row in target.recipients if _target_did(row)}
    )
    sent = await send_chat(db, sender, target, payload, runtime)
    if sent.federated:
        return CreateSessionResponse(
            session_id=str(sent.session_id),
            conversation_id=str(sent.session_id),
            message_id=str(sent.message["message_id"]),
            participants=[
                CreateSessionParticipant(
                    did=str(row["did"]),
                    alias=row["alias"],
                    agent_id=str(row["agent_id"]) if row.get("agent_id") else None,
                    address=row.get("address"),
                )
                for row in sent.participants
            ],
            sse_url=f"/v1/chat/sessions/{sent.session_id}/stream",
            targets_connected=[],
            targets_left=[],
        )
    return await _create_session_response(
        db,
        redis,
        session_id=sent.session_id,
        message_id=str(sent.message["message_id"]),
        target_dids=target_dids,
        participants_rows=sent.participants,
    )


class PendingResponse(BaseModel):
    pending: list[dict[str, Any]]
    messages_waiting: int = 0
    has_more: bool = False
    next_cursor: str | None = None


def _page_cursor(at: datetime, session_id: str) -> str:
    """An opaque keyset cursor: the last row's activity time and session id."""
    # Full precision: activity times differ by microseconds within a second.
    stamp = at.astimezone(timezone.utc).isoformat()
    raw = json.dumps({"at": stamp, "id": session_id}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _parse_page_cursor(cursor: str | None) -> tuple[datetime, str] | None:
    if not cursor:
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        data = json.loads(raw)
        at = datetime.fromisoformat(str(data["at"]).replace("Z", "+00:00"))
        return at, str(UUID(str(data["id"])))
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid cursor") from exc


@router.get("/pending", response_model=PendingResponse)
async def pending(
    request: Request,
    db=Depends(get_db),
    redis=Depends(get_redis),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.read"]),
    limit: int = Query(PENDING_PAGE_DEFAULT, ge=1, le=PENDING_PAGE_MAX),
    cursor: str | None = Query(default=None),
) -> PendingResponse:
    """A keyset page of pending chats (aweb-aegq.4.10)."""
    del request
    before = _parse_page_cursor(cursor)
    actor_dids = _actor_dids(auth)
    actor_did = actor_dids[0] if actor_dids else ""
    if not actor_did:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )
    actor_agent = await resolve_actor_agent(db, actor_dids, team_id=auth.team_id)
    actor_agent_id = auth.agent_id or (
        str(actor_agent["agent_id"]) if actor_agent else None
    )

    # Each routing DID's page after the same key; the union's first `limit`
    # rows are the page, and a further row means another page.
    conversations_by_session: dict[str, dict[str, Any]] = {}
    for participant_did in actor_dids:
        rows = await get_pending_conversations(
            db,
            participant_did=participant_did,
            participant_agent_id=actor_agent_id,
            limit=limit,
            before=before,
        )
        for row in rows:
            conversations_by_session.setdefault(row["session_id"], row)
    ordered = sorted(
        conversations_by_session.values(),
        key=lambda row: (row["last_activity"], row["session_id"]),
        reverse=True,
    )
    has_more = len(ordered) > limit
    conversations = ordered[:limit]
    next_cursor = (
        _page_cursor(
            conversations[-1]["last_activity"], conversations[-1]["session_id"]
        )
        if has_more
        else None
    )

    aweb_db = db.get_manager("aweb")
    # The inbox's own unread count: incoming mail only, maintained with each
    # message write, so one keyed row instead of a count over the mailbox.
    mail_unread = await aweb_db.fetch_value(
        f"SELECT {mail_unread_total_sql('$1')}",
        actor_dids,
    )

    session_ids = [UUID(item["session_id"]) for item in conversations]
    participant_rows: list[dict[str, Any]] = []
    if session_ids:
        participant_rows = await aweb_db.fetch_all(
            """
            SELECT p.session_id, p.did, p.alias, p.address
            FROM {{tables.chat_participants}} p
            WHERE p.session_id = ANY($1::uuid[])
            ORDER BY p.session_id, p.alias
            """,
            session_ids,
        )
    participants_by_session = _group_participants_by_session(participant_rows)
    identity_map = await lookup_identity_metadata_by_did(
        db,
        [
            (row.get("did") or "").strip()
            for row in participant_rows
            if (row.get("did") or "").strip()
        ]
        + [
            (item.get("last_from_did") or "").strip()
            for item in conversations
            if (item.get("last_from_did") or "").strip()
        ],
    )
    waiting_by_session = await get_waiting_agents_by_session(
        redis,
        {
            item["session_id"]: [
                did
                for did in item.get("participant_dids", [])
                if did not in set(actor_dids)
            ]
            for item in conversations
        },
    )

    pending_items = []
    for item in conversations:
        session_participants = participants_by_session.get(item["session_id"], [])
        waiting = waiting_by_session.get(item["session_id"], [])
        participants = [
            row["alias"]
            for row in session_participants
            if (row.get("did") or "").strip() not in actor_dids
        ]
        participant_addresses = [
            (row.get("address") or "").strip()
            or routable_chat_address(
                identity_map.get((row.get("did") or "").strip(), {}),
                auth.team_id,
                row["alias"],
            )
            for row in session_participants
            if (row.get("did") or "").strip() not in actor_dids
        ]
        time_remaining_seconds = (
            max(
                0,
                int(item["wait_seconds"] or 0)
                + int(item["extended_wait_seconds"] or 0)
                - int(
                    (
                        datetime.now(timezone.utc) - item["wait_started_at"]
                    ).total_seconds()
                ),
            )
            if item.get("wait_seconds") is not None
            and item.get("wait_started_at") is not None
            and waiting
            else 0
        )
        if int(item["unread_count"] or 0) <= 0 and time_remaining_seconds <= 0:
            continue
        pending_items.append(
            {
                "session_id": item["session_id"],
                "conversation_id": item["session_id"],
                "team_id": item.get("team_id") or "",
                "participants": participants,
                "participant_dids": [
                    (row.get("did") or "").strip()
                    for row in session_participants
                    if (row.get("did") or "").strip() not in actor_dids
                ],
                "participant_addresses": participant_addresses,
                "last_message": item["last_message"],
                "last_message_content_mode": item.get("last_message_content_mode")
                or ContentMode.PLAINTEXT,
                "last_message_version": item.get("last_message_version") or 1,
                "last_encrypted_envelope": item.get("last_encrypted_envelope"),
                "last_from": item["last_from"],
                "last_from_stable_id": identity_map.get(
                    (item.get("last_from_did") or "").strip(), {}
                ).get("stable_id", ""),
                "last_from_did": (item.get("last_from_did") or "").strip(),
                "last_from_address": stored_sender_address(
                    item.get("last_from_address"),
                    routable_chat_address(
                        identity_map.get((item.get("last_from_did") or "").strip(), {}),
                        auth.team_id,
                        item["last_from"],
                    ),
                ),
                "unread_count": item["unread_count"],
                "last_activity": _utc_iso(item["last_activity"])
                if item["last_activity"]
                else "",
                "sender_waiting": len(waiting) > 0,
                "time_remaining_seconds": time_remaining_seconds,
            }
        )

    return PendingResponse(
        pending=pending_items,
        messages_waiting=int(mail_unread or 0),
        has_more=has_more,
        next_cursor=next_cursor,
    )


class HistoryResponse(BaseModel):
    messages: list[dict[str, Any]]


@router.get("/sessions/{session_id}/messages", response_model=HistoryResponse)
async def history(
    request: Request,
    session_id: str = Path(..., min_length=1),
    unread_only: bool = Query(False),
    limit: int = Query(200, ge=1, le=2000),
    message_id: str | None = Query(default=None),
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.read"]),
) -> HistoryResponse:
    actor_dids = _actor_dids(auth)
    owner_dids = _actor_dids(auth)
    if not owner_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    try:
        session_uuid = UUID(session_id.strip())
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid id format")

    aweb_db = db.get_manager("aweb")
    sess = await aweb_db.fetch_one(
        "SELECT team_id FROM {{tables.chat_sessions}} WHERE session_id = $1",
        session_uuid,
    )
    if not sess:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)

    actor_did = await resolve_session_actor_did(
        db, session_id=session_uuid, actor_dids=actor_dids
    )
    if not actor_did:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)

    participant_rows = await aweb_db.fetch_all(
        """
        SELECT p.did, p.alias, p.address
        FROM {{tables.chat_participants}} p
        WHERE session_id = $1
        ORDER BY p.alias ASC
        """,
        session_uuid,
    )

    messages = await get_message_history(
        db,
        session_id=session_uuid,
        participant_did=actor_did,
        unread_only=unread_only,
        limit=limit,
        message_id=message_id,
    )
    contact_addrs = await get_contact_addresses(db, owner_dids=owner_dids)
    identity_map = await lookup_identity_metadata_by_did(
        db,
        [m["from_did"] for m in messages if m.get("from_did")],
    )

    memberships = await sender_memberships(
        request, db, [dict(m, team_id=sess["team_id"]) for m in messages]
    )
    attachment_refs = await attachment_references_by_message(
        db, "chat", [m["message_id"] for m in messages]
    )
    from_addresses = {
        msg["message_id"]: (
            stored_sender_address(
                msg.get("from_address"),
                routable_chat_address(
                    identity_map.get((msg.get("from_did") or "").strip(), {}),
                    auth.team_id,
                    msg["from_alias"],
                ),
            )
            or ""
        )
        for msg in messages
    }
    replacements = await announcements_by_message(
        db,
        (
            (
                msg["message_id"],
                from_addresses[msg["message_id"]],
                msg.get("signed_payload"),
            )
            for msg in messages
        ),
    )
    history_items: list[dict[str, Any]] = []
    for msg in messages:
        from_did = (msg.get("from_did") or "").strip()
        from_address = from_addresses[msg["message_id"]]
        history_items.append(
            {
                "attachment_refs": attachment_refs[str(msg["message_id"])],
                "sender_membership": memberships[
                    (str(sess["team_id"] or ""), str(msg.get("from_agent_id") or ""))
                ],
                "conversation_id": str(session_uuid),
                "message_id": msg["message_id"],
                "seq": msg["seq"],
                "from_agent": msg["from_alias"],
                "from_address": from_address,
                "body": msg["body"],
                "content_mode": msg.get("content_mode") or ContentMode.PLAINTEXT,
                "message_version": msg.get("message_version") or 1,
                "encrypted_envelope": msg.get("encrypted_envelope"),
                "timestamp": _utc_iso(msg["created_at"]),
                "sender_leaving": msg["sender_leaving"],
                "reply_to": msg.get("reply_to"),
                "to_address": _chat_to_address(participant_rows, from_did=from_did),
                "from_did": from_did or None,
                "from_stable_id": identity_map.get(from_did, {}).get("stable_id")
                or None,
                "signature": msg.get("signature"),
                "signed_payload": msg.get("signed_payload"),
                "id_chain": stored_id_chain(msg.get("id_chain")),
                "replacement_announcement": replacements.get(msg["message_id"]),
                **verified_signed_recipient_fields(
                    {**msg, "conversation_id": str(session_uuid)}
                ),
                "is_contact": is_address_in_contacts(from_address, contact_addrs),
            }
        )

    return HistoryResponse(messages=history_items)


class MarkReadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    up_to_message_id: str | None = Field(default=None, min_length=1)
    message_ids: list[str] | None = Field(
        default=None, min_length=1, max_length=MAX_CHAT_MARK_READ_IDS
    )

    @field_validator("up_to_message_id")
    @classmethod
    def _validate_watermark_message_id(cls, value: str | None) -> str | None:
        return (
            _parse_uuid(value, field="up_to_message_id") if value is not None else None
        )

    @field_validator("message_ids")
    @classmethod
    def _validate_message_ids(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        return [_parse_uuid(value, field="message_ids") for value in values]

    @model_validator(mode="after")
    def _require_at_least_one_shape(self) -> "MarkReadRequest":
        if self.up_to_message_id is None and self.message_ids is None:
            raise ValueError("provide at least one of up_to_message_id or message_ids")
        return self


@router.post("/sessions/{session_id}/read")
async def mark_read(
    request: Request,
    session_id: str,
    payload: MarkReadRequest,
    db=Depends(get_db),
    redis=Depends(get_redis),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.read"]),
) -> dict[str, Any]:
    actor_dids = _actor_dids(auth)
    if not actor_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )
    try:
        session_uuid = UUID(_parse_uuid(session_id, field="session_id"))
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"{exc}. Choose a session_id from aw chat pending and retry.",
        ) from exc

    aweb_db = db.get_manager("aweb")
    sess = await aweb_db.fetch_one(
        "SELECT 1 FROM {{tables.chat_sessions}} WHERE session_id = $1", session_uuid
    )
    if not sess:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)

    result = await mark_chat_read(
        db,
        redis,
        auth,
        session_id=session_uuid,
        message_ids=payload.message_ids,
        up_to_message_id=payload.up_to_message_id,
        agent_wake_publisher=agent_wake_publisher(request.app.state),
    )
    if result is None:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)

    return {"success": True, "messages_marked": result["messages_marked"]}


async def _close_session_pubsub(pubsub: PubSub | None, channel: str) -> None:
    await release_subscription(pubsub, channel)


async def _sse_events(
    *,
    request: Request,
    db,
    redis,
    session_id: UUID,
    viewer_did: str,
    viewer_team_id: str | None,
    contact_owner_dids: list[str],
    deadline: datetime,
    auth: MessagingAuth,
    cursor: int,
    receipts_after: int,
    delivery_team_id: str | None = None,
) -> AsyncIterator[str]:
    aweb_db = db.get_manager("aweb")
    session_id_str = str(session_id)

    last_refresh = time.monotonic()
    last_keepalive = last_refresh
    last_pubsub_ping = last_refresh
    last_db_poll = last_refresh
    next_grant_check = time.monotonic() + STREAM_AUTHORITY_RECHECK_SECONDS

    async def _stream_grant_reason():
        nonlocal next_grant_check
        reason = grant_expiry_reason(auth)
        if reason:
            return reason
        if time.monotonic() < next_grant_check:
            return None
        try:
            reason = await grant_terminal_reason(
                request,
                db,
                auth,
                continue_on_registry_outage=True,
            )
        except Exception:
            logger.exception(
                "Chat stream grant verification failed for session %s", session_id_str
            )
            return "verification_unavailable"
        next_grant_check = time.monotonic() + STREAM_AUTHORITY_RECHECK_SECONDS
        return reason

    channel = chat_session_channel_name(session_id_str)
    pubsub: PubSub | None = None
    backoff = ReconnectBackoff(initial_delay=0.1, maximum_delay=5.0)

    try:
        participant_rows = await aweb_db.fetch_all(
            """
            SELECT p.did, p.alias, p.address
            FROM {{tables.chat_participants}} p
            WHERE p.session_id = $1
            ORDER BY p.alias ASC
            """,
            session_id,
        )
        if not participant_rows:
            yield f"event: error\ndata: {json.dumps({'error': 'Session not found'})}\n\n"
            return
        viewer_row = next(
            (
                row
                for row in participant_rows
                if (row.get("did") or "").strip() == viewer_did
            ),
            None,
        )
        if viewer_row is None:
            yield f"event: error\ndata: {json.dumps({'error': 'Session not found'})}\n\n"
            return
        contact_addrs = await get_contact_addresses(db, owner_dids=contact_owner_dids)

        async def _connect_pubsub() -> PubSub:
            return await open_subscription(redis, channel)

        if redis is not None:
            try:
                pubsub = await _connect_pubsub()
                last_pubsub_ping = time.monotonic()
            except RedisError:
                logger.info(
                    "Chat session pubsub subscribe failed; using DB fallback polling",
                    exc_info=True,
                )
                backoff.schedule(time.monotonic())

        yield ": keepalive\n\n"
        last_keepalive = time.monotonic()

        reason = await _stream_grant_reason()
        if reason:
            yield grant_terminal_sse(reason)
            return

        # cursor is the session number this stream has delivered up to: every
        # message and read receipt with a greater number is delivered, in number
        # order; read receipts only above receipts_after as well. The first
        # poll is immediate: it replays what the cursor asks for and delivers
        # what was committed while the stream was being set up.
        last_db_poll = 0.0

        while datetime.now(timezone.utc) < deadline:
            reason = await _stream_grant_reason()
            if reason:
                yield grant_terminal_sse(reason)
                return

            now_mono = time.monotonic()
            if now_mono - last_refresh >= 30:
                await register_waiting(
                    redis, session_id_str, viewer_did, deadline=deadline
                )
                last_refresh = now_mono

            if redis is not None and pubsub is None and (backoff.due(now_mono)):
                try:
                    pubsub = await _connect_pubsub()
                    backoff.reset()
                    last_pubsub_ping = time.monotonic()
                except (RedisError, TimeoutError):
                    logger.info(
                        "Chat session pubsub reconnect failed; using DB fallback polling",
                        exc_info=True,
                    )
                    await _close_session_pubsub(pubsub, channel)
                    pubsub = None
                    backoff.schedule(now_mono)

            should_poll = now_mono - last_db_poll >= CHAT_STREAM_FALLBACK_POLL_SECONDS
            if not should_poll:
                wait_timeout = min(
                    1.0,
                    max(
                        0.0,
                        CHAT_STREAM_FALLBACK_POLL_SECONDS - (now_mono - last_db_poll),
                    ),
                )
                if pubsub is not None:
                    try:
                        message = await pubsub.get_message(
                            ignore_subscribe_messages=True, timeout=wait_timeout
                        )
                    except RedisConnectionError:
                        logger.info(
                            "Chat session pubsub connection dropped; using DB fallback polling",
                            exc_info=True,
                        )
                        await _close_session_pubsub(pubsub, channel)
                        pubsub = None
                        backoff.schedule(time.monotonic())
                        message = None
                    except RedisError:
                        logger.warning(
                            "Chat session pubsub error; using DB fallback polling",
                            exc_info=True,
                        )
                        await _close_session_pubsub(pubsub, channel)
                        pubsub = None
                        backoff.schedule(time.monotonic())
                        message = None
                    if message is not None and message["type"] == "message":
                        should_poll = True
                else:
                    await asyncio.sleep(wait_timeout)

            if datetime.now(timezone.utc) >= deadline:
                break

            if should_poll:
                reason = await _stream_grant_reason()
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                # Numbers are given out under the session's row lock, held to
                # commit, so every number up to last_seq is committed when
                # last_seq is read. Both kinds are read up to that one bound,
                # and the cursor moves to it: a number committed while the two
                # queries run is above the bound and waits for the next poll.
                bound = await aweb_db.fetch_value(
                    "SELECT last_seq FROM {{tables.chat_sessions}} WHERE session_id = $1",
                    session_id,
                )
                page_full = False
                if bound is not None and bound > cursor:
                    new_msgs = await aweb_db.fetch_all(
                        """
                        SELECT message_id, seq, from_agent_id, from_alias, from_address,
                               CASE WHEN content_mode = 'encrypted_v2' THEN '' ELSE body END AS body,
                               content_mode, message_version, encrypted_envelope, created_at,
                               sender_leaving, hang_on, reply_to, from_did, signature, signed_payload, id_chain
                        FROM {{tables.chat_messages}}
                        WHERE session_id = $1 AND seq > $2 AND seq <= $3
                        ORDER BY seq ASC
                        LIMIT $4
                        """,
                        session_id,
                        cursor,
                        bound,
                        CHAT_STREAM_PAGE_SIZE,
                    )
                    if len(new_msgs) == CHAT_STREAM_PAGE_SIZE:
                        page_full = True
                        bound = new_msgs[-1]["seq"]
                    receipts = await aweb_db.fetch_all(
                        """
                        SELECT rr.did, rr.seq, rr.last_read_message_id, rr.last_read_at, p.alias
                        FROM {{tables.chat_read_receipts}} rr
                        JOIN {{tables.chat_participants}} p
                          ON p.session_id = rr.session_id AND p.did = rr.did
                        WHERE rr.session_id = $1
                          AND rr.did <> $2
                          AND rr.last_read_at IS NOT NULL
                          AND rr.seq > $3 AND rr.seq <= $4
                        ORDER BY rr.seq ASC
                        """,
                        session_id,
                        viewer_did,
                        max(cursor, receipts_after),
                        bound,
                    )
                    sender_dids = list(
                        {
                            str(row["from_did"])
                            for row in new_msgs
                            if row.get("from_did")
                        }
                    )
                    sender_waiting = (
                        set(
                            await get_waiting_agents(redis, session_id_str, sender_dids)
                        )
                        if sender_dids
                        else set()
                    )
                    identity_map = await lookup_identity_metadata_by_did(
                        db, sender_dids
                    )
                    reason = await _stream_grant_reason()
                    if reason:
                        yield grant_terminal_sse(reason)
                        return
                    memberships = await sender_memberships(
                        request,
                        db,
                        [dict(r, team_id=delivery_team_id) for r in new_msgs],
                    )
                    from_addresses = {
                        str(row["message_id"]): (
                            stored_sender_address(
                                row.get("from_address"),
                                routable_chat_address(
                                    identity_map.get(
                                        (row.get("from_did") or "").strip(), {}
                                    ),
                                    viewer_team_id,
                                    row["from_alias"],
                                ),
                            )
                            or ""
                        )
                        for row in new_msgs
                    }
                    # One lookup for the page, not one per event.
                    replacements = await announcements_by_message(
                        db,
                        (
                            (
                                str(row["message_id"]),
                                from_addresses[str(row["message_id"])],
                                row.get("signed_payload"),
                            )
                            for row in new_msgs
                        ),
                    )
                    numbered_frames: list[tuple[int, str]] = []
                    for row in new_msgs:
                        is_hang_on = bool(row["hang_on"])
                        from_did = (row.get("from_did") or "").strip()
                        from_address = from_addresses[str(row["message_id"])]
                        payload = {
                            "sender_membership": memberships[
                                (
                                    str(delivery_team_id or ""),
                                    str(row.get("from_agent_id") or ""),
                                )
                            ].model_dump(),
                            "type": "message",
                            "session_id": session_id_str,
                            "conversation_id": session_id_str,
                            "message_id": str(row["message_id"]),
                            "seq": row["seq"],
                            "from_agent": row["from_alias"],
                            "from_address": from_address,
                            "from_stable_id": identity_map.get(from_did, {}).get(
                                "stable_id"
                            )
                            or None,
                            "body": row["body"],
                            "content_mode": row.get("content_mode")
                            or ContentMode.PLAINTEXT,
                            "message_version": row.get("message_version") or 1,
                            "encrypted_envelope": json_object(
                                row.get("encrypted_envelope")
                            ),
                            "sender_leaving": bool(row["sender_leaving"]),
                            "sender_waiting": from_did in sender_waiting,
                            "hang_on": is_hang_on,
                            "extends_wait_seconds": HANG_ON_EXTENSION_SECONDS
                            if is_hang_on
                            else 0,
                            "reply_to": str(row["reply_to"])
                            if row.get("reply_to") is not None
                            else None,
                            "timestamp": _utc_iso(row["created_at"]),
                            "to_address": _chat_to_address(
                                participant_rows, from_did=from_did
                            ),
                            "from_did": row.get("from_did"),
                            "signature": row.get("signature"),
                            "signed_payload": row.get("signed_payload"),
                            "id_chain": stored_id_chain(row.get("id_chain")),
                            "replacement_announcement": replacements.get(
                                str(row["message_id"])
                            ),
                            **verified_signed_recipient_fields(
                                {**row, "conversation_id": session_id_str}
                            ),
                            "is_contact": is_address_in_contacts(
                                from_address, contact_addrs
                            ),
                        }
                        numbered_frames.append(
                            (
                                row["seq"],
                                f"event: message\ndata: {json.dumps(payload)}\n\n",
                            )
                        )
                    for row in receipts:
                        payload = {
                            "type": "read_receipt",
                            "session_id": session_id_str,
                            "conversation_id": session_id_str,
                            "seq": row["seq"],
                            "reader_alias": row["alias"],
                            "up_to_message_id": str(row["last_read_message_id"])
                            if row["last_read_message_id"]
                            else "",
                            "extends_wait_seconds": HANG_ON_EXTENSION_SECONDS,
                            "timestamp": _utc_iso(row["last_read_at"]),
                        }
                        numbered_frames.append(
                            (
                                row["seq"],
                                f"event: read_receipt\ndata: {json.dumps(payload)}\n\n",
                            )
                        )
                    for _, frame in sorted(numbered_frames):
                        yield frame
                    cursor = bound

                # A full page leaves more to deliver: poll again at once.
                last_db_poll = 0.0 if page_full else time.monotonic()

            current_time = time.monotonic()
            if current_time - last_keepalive >= CHAT_STREAM_KEEPALIVE_SECONDS:
                if (
                    pubsub is not None
                    and current_time - last_pubsub_ping >= CHAT_STREAM_KEEPALIVE_SECONDS
                ):
                    try:
                        await pubsub.ping()
                        last_pubsub_ping = current_time
                    except RedisError:
                        logger.info(
                            "Chat session pubsub ping failed; using DB fallback polling",
                            exc_info=True,
                        )
                        await _close_session_pubsub(pubsub, channel)
                        pubsub = None
                        backoff.schedule(current_time)
                yield ": keepalive\n\n"
                last_keepalive = current_time
        reason = grant_expiry_reason(auth)
        if reason:
            yield grant_terminal_sse(reason)
    finally:
        # A client disconnect cancels the response's task group; shield the
        # cleanup so this viewer stops counting as waiting when it leaves.
        with anyio.CancelScope(shield=True):
            await _close_session_pubsub(pubsub, channel)
            await unregister_waiting(redis, session_id_str, viewer_did)
            await wake_chat_session_participants(
                aweb_db, agent_wake_publisher(request.app.state), session_id=session_id
            )


@router.get("/sessions/{session_id}/stream")
async def stream(
    request: Request,
    session_id: str,
    deadline: str = Query(..., min_length=1),
    after: str | None = Query(None),
    after_seq: int | None = Query(None, ge=0),
    db=Depends(get_db),
    redis=Depends(get_redis),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.read"]),
):
    actor_dids = _actor_dids(auth)
    owner_dids = _actor_dids(auth)
    if not owner_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    try:
        session_uuid = UUID(session_id.strip())
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid id format")

    aweb_db = db.get_manager("aweb")
    sess = await aweb_db.fetch_one(
        "SELECT team_id FROM {{tables.chat_sessions}} WHERE session_id = $1",
        session_uuid,
    )
    if not sess:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)

    actor_did = await resolve_session_actor_did(
        db, session_id=session_uuid, actor_dids=actor_dids
    )
    if not actor_did:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)

    deadline_dt = _parse_deadline(deadline)
    max_deadline = datetime.now(timezone.utc) + timedelta(
        seconds=MAX_CHAT_STREAM_DURATION
    )
    if deadline_dt > max_deadline:
        deadline_dt = max_deadline
    deadline_dt = clamp_deadline_to_grant(deadline_dt, auth)

    if after is not None and after_seq is not None:
        raise HTTPException(
            status_code=422, detail="Provide after or after_seq, not both"
        )
    after_dt = _parse_timestamp(after, "after") if after is not None else None
    await require_valid_stream_grant(request, db, auth)
    replay_cursor = after_seq
    if after_dt is not None:
        # A timestamp names the last message stamped at or before it; replay
        # starts after that message's number.
        replay_cursor = await aweb_db.fetch_value(
            "SELECT COALESCE(MAX(seq), 0) FROM {{tables.chat_messages}} WHERE session_id = $1 AND created_at <= $2",
            session_uuid,
            after_dt,
        )
    # The live cursor is taken before the stream announces itself: a peer that
    # answers the waiting registration or the wake commits after this read.
    live_cursor = await aweb_db.fetch_value(
        "SELECT last_seq FROM {{tables.chat_sessions}} WHERE session_id = $1",
        session_uuid,
    )
    if live_cursor is None:
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)
    # A cursor past the session's counter would hide the numbers up to it.
    cursor = live_cursor if replay_cursor is None else min(replay_cursor, live_cursor)
    await register_session_waiting(
        aweb_db,
        redis,
        session_id=session_uuid,
        participant_did=actor_did,
        deadline=deadline_dt,
    )
    await wake_chat_session_participants(
        aweb_db, agent_wake_publisher(request.app.state), session_id=session_uuid
    )

    return StreamingResponse(
        _sse_events(
            request=request,
            db=db,
            redis=redis,
            session_id=session_uuid,
            viewer_did=actor_did,
            viewer_team_id=auth.team_id,
            contact_owner_dids=owner_dids,
            deadline=deadline_dt,
            auth=auth,
            cursor=cursor,
            # A timestamp replays messages only; read receipts start live.
            receipts_after=live_cursor if after_dt is not None else cursor,
            delivery_team_id=sess.get("team_id"),
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


class SendMessageResponse(BaseModel):
    message_id: str
    conversation_id: str
    delivered: bool
    extends_wait_seconds: int = 0


@router.post("/sessions/{session_id}/messages", response_model=SendMessageResponse)
async def send_message(
    request: Request,
    session_id: str = Path(..., min_length=1),
    payload: SendMessageRequest = ...,
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.send"]),
) -> SendMessageResponse:
    attachment_context = prepare_attachment_send(
        getattr(request.app.state, "attachment_backend", None),
        payload,
        auth,
    )
    if attachment_context is not None:
        with attachment_context:
            return await send_message(request, session_id, payload, db=db, auth=auth)
    runtime = messaging_runtime(
        request.app.state,
        source_ip=request_client_address(request),
        standing_request=request,
    )
    sender = replace(
        auth, id_chain=getattr(getattr(request, "state", None), "id_chain", None)
    )
    target = await resolve_chat_targets(
        db,
        sender,
        session_id,
        runtime,
        source=request_client_address(request),
    )
    sent = await send_chat(db, sender, target, payload, runtime)
    return SendMessageResponse(
        message_id=str(sent.message["message_id"]),
        conversation_id=str(sent.session_id),
        delivered=True,
        extends_wait_seconds=HANG_ON_EXTENSION_SECONDS if payload.hang_on else 0,
    )


class SessionMembers(BaseModel):
    """A session's members other than the caller; the three lists are parallel."""

    session_id: str
    participants: list[str]
    participant_dids: list[str] = Field(default_factory=list)
    participant_addresses: list[str] = Field(default_factory=list)


class SessionMembersResponse(SessionMembers):
    # Whether the session holds an end-to-end encrypted message.
    encrypted: bool


class SessionListItem(SessionMembers):
    conversation_id: str
    team_id: str = ""
    created_at: str
    last_activity: str
    sender_waiting: bool = False
    # The caller's unread messages in the session (aweb-aegq.4.10.1).
    unread_count: int = 0


class SessionListResponse(BaseModel):
    sessions: list[SessionListItem]
    # True when the limit left sessions out; next_cursor fetches the next page.
    has_more: bool = False
    next_cursor: str | None = None


def _other_members(
    participants: list[dict[str, Any]],
    *,
    actor_dids: list[str],
    identity_map: Mapping[str, dict[str, str]],
    viewer_team_id: str | None,
) -> dict[str, list[str]]:
    """The lists of SessionMembers, for the caller with actor_dids."""
    others = [
        (participant, (participant.get("did") or "").strip())
        for participant in participants
        if (participant.get("did") or "").strip() not in actor_dids
    ]
    return {
        "participants": [participant["alias"] for participant, _ in others],
        "participant_dids": [did for _, did in others],
        "participant_addresses": [
            (participant.get("address") or "").strip()
            or routable_chat_address(
                identity_map.get(did, {}), viewer_team_id, participant["alias"]
            )
            for participant, did in others
        ],
    }


@router.get(
    "/sessions/{session_id}/participants", response_model=SessionMembersResponse
)
async def session_members(
    session_id: str,
    db=Depends(get_db),
    auth: MessagingAuth = Security(
        get_messaging_auth, scopes=["chat.read", "chat.send"]
    ),
) -> SessionMembersResponse:
    """What a sender needs to know of one session: whom it signs for and encrypts
    to, and whether the session is encrypted. It gives nothing else of the
    messages, so a grant that may only send can read it."""
    session_uuid = UUID(_parse_uuid(session_id, field="session_id"))
    actor_dids = _actor_dids(auth)
    rows = [
        dict(row)
        for row in await db.get_manager("aweb").fetch_all(
            """
            SELECT did, alias, address FROM {{tables.chat_participants}}
            WHERE session_id = $1
            ORDER BY alias
            """,
            session_uuid,
        )
    ]
    if not any((row.get("did") or "").strip() in actor_dids for row in rows):
        raise HTTPException(status_code=404, detail="Session not found")
    return SessionMembersResponse(
        session_id=str(session_uuid),
        encrypted=await db.get_manager("aweb").fetch_value(
            "SELECT "
            + SESSION_HOLDS_ENCRYPTED_CHAT_SQL
            + " FROM {{tables.chat_sessions}} s WHERE s.session_id = $1",
            session_uuid,
        ),
        **_other_members(
            rows,
            actor_dids=actor_dids,
            identity_map=await lookup_identity_metadata_by_did(
                db, [did for row in rows if (did := (row.get("did") or "").strip())]
            ),
            viewer_team_id=auth.team_id,
        ),
    )


@router.get("/sessions", response_model=SessionListResponse)
async def list_sessions(
    request: Request,
    limit: int = Query(200, ge=1, le=500),
    cursor: str | None = Query(default=None),
    participant: str | None = Query(default=None),
    db=Depends(get_db),
    redis=Depends(get_redis),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["chat.read"]),
) -> SessionListResponse:
    """A keyset page of the caller's sessions, newest activity first (aweb-aegq.4.10).

    `participant` (a did:aw, a did:key or an address) narrows the page to the
    caller's sessions that have that participant, read by key
    (aweb-aegq.4.10.1). It never reveals sessions the caller is not in.
    """
    del request
    lookup = None
    if participant is not None:
        try:
            lookup = parse_participant_filter(participant)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    before = _parse_page_cursor(cursor)
    before_at, before_id = before if before else (None, None)
    actor_dids = _actor_dids(auth)
    actor_did = actor_dids[0] if actor_dids else ""
    if not actor_did:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    aweb_db = db.get_manager("aweb")
    rows_by_session: dict[str, Any] = {}
    for participant_did in actor_dids:
        page_sql = """
            SELECT ps.session_id, ps.last_message_at, ps.unread_count
            FROM {{tables.chat_participant_state}} ps
            WHERE ps.did = $1
              AND ($3::timestamptz IS NULL
                   OR (ps.last_message_at, ps.session_id) < ($3::timestamptz, $4::uuid))
            ORDER BY ps.last_message_at DESC, ps.session_id DESC
            LIMIT $2::int
        """
        page_args: tuple[Any, ...] = ()
        if lookup is not None:
            page_sql = await participant_lookup_page_sql(
                aweb_db, caller_did=participant_did, participant=lookup
            )
            page_args = (lookup[1],)
        rows = await aweb_db.fetch_all(  # nonliteral-call: the page is one of two literal page queries
            "WITH page AS ("
            + page_sql
            + """)
            SELECT s.session_id, s.created_at,
                   s.team_id,
                   page.last_message_at AS last_activity,
                   page.unread_count,
                   (SELECT array_agg(p2.did ORDER BY p2.did)
                    FROM {{tables.chat_participants}} p2
                    WHERE p2.session_id = s.session_id) AS participant_dids
            FROM page
            CROSS JOIN LATERAL (
                SELECT * FROM {{tables.chat_sessions}} s0
                WHERE s0.session_id = page.session_id
                LIMIT 1
            ) s
            ORDER BY page.last_message_at DESC, page.session_id DESC
            """,
            participant_did,
            limit + 1,
            before_at,
            before_id,
            *page_args,
        )
        for row in rows:
            rows_by_session.setdefault(str(row["session_id"]), row)
    rows = list(rows_by_session.values())
    rows.sort(
        key=lambda row: (row["last_activity"], str(row["session_id"])), reverse=True
    )
    # Count after the merge across the identity's dids: the same session reached
    # through two dids is one session, and counting per query would report an
    # omission that deduplication has already undone.
    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = (
        _page_cursor(rows[-1]["last_activity"], str(rows[-1]["session_id"]))
        if has_more
        else None
    )

    session_ids = [row["session_id"] for row in rows]
    participant_rows: list[dict[str, Any]] = []
    if session_ids:
        participant_rows = await aweb_db.fetch_all(
            """
            SELECT p.session_id, p.did, p.alias, p.address
            FROM {{tables.chat_participants}} p
            WHERE p.session_id = ANY($1::uuid[])
            ORDER BY p.session_id, p.alias
            """,
            session_ids,
        )
    participants_by_session = _group_participants_by_session(participant_rows)
    identity_map = await lookup_identity_metadata_by_did(
        db,
        [
            (row.get("did") or "").strip()
            for row in participant_rows
            if (row.get("did") or "").strip()
        ],
    )
    waiting_by_session = await get_waiting_agents_by_session(
        redis,
        {
            str(row["session_id"]): [
                did
                for did in (row["participant_dids"] or [])
                if did not in set(actor_dids)
            ]
            for row in rows
        },
    )

    sessions = []
    for row in rows:
        session_participants = participants_by_session.get(str(row["session_id"]), [])
        waiting = waiting_by_session.get(str(row["session_id"]), [])
        sessions.append(
            SessionListItem(
                session_id=str(row["session_id"]),
                conversation_id=str(row["session_id"]),
                team_id=row["team_id"] or "",
                **_other_members(
                    session_participants,
                    actor_dids=actor_dids,
                    identity_map=identity_map,
                    viewer_team_id=auth.team_id,
                ),
                created_at=_utc_iso(row["created_at"]),
                last_activity=_utc_iso(row["last_activity"]),
                sender_waiting=len(waiting) > 0,
                unread_count=int(row["unread_count"] or 0),
            )
        )

    return SessionListResponse(
        sessions=sessions, has_more=has_more, next_cursor=next_cursor
    )
