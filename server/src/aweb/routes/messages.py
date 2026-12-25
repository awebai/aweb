from __future__ import annotations

from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql

from aweb.messaging.kinds import CONVERSATION_HOLDS_ENCRYPTED_MAIL_SQL, ContentMode

from aweb.messaging.mail_models import SendMessageRequest as SendMessageRequest
from aweb.client_address import request_client_address
from aweb.agent_wake import agent_wake_publisher, did_wake_key
from aweb.message_draft import (
    DRAFT_KINDS,
    MAX_DRAFT_TEXT_BYTES,
    MAX_SENDER_DRAFTS_PER_WINDOW,
    MESSAGE_DRAFT_EVENT,
    MIN_DRAFT_INTERVAL_MS,
    SENDER_DRAFT_WINDOW_SECONDS,
    draft_kind_refusal,
    draft_rate_key,
    publish_message_draft,
)
from awid.ratelimit import RedisFixedWindowRateLimiter
from aweb.messaging.mail_attribution import (
    exact_incoming_mail_sql,
    historical_recipients_sql,
    readable_mail_sql,
)
from aweb.messaging.mail_summary import mail_unread_total_sql
from aweb.messaging.replacement_announcements import announcements_by_message
from aweb.messaging.thread_notices import ACTIONABLE_MAIL_SQL, UNREAD_MAIL_SQL

from aweb.identity_auth_deps import auth_dids, participant_dids
from aweb.attachment_service import (
    prepare_attachment_send,
    attachment_references_by_message,
)

import json
from dataclasses import asdict, replace
from datetime import datetime, timezone
from typing import Annotated, Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Security
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_serializer,
    model_validator,
)

from awid.pagination import decode_cursor, encode_cursor, validate_pagination_params
from aweb.deps import get_db, get_redis
from aweb.hooks import mutation_callback
from aweb.id_chain_auth import stored_id_chain
from aweb.identity_metadata import lookup_identity_metadata_by_did
from aweb.identity_auth_deps import MessagingAuth, get_messaging_auth
from aweb.messaging.mail_ack import acknowledge_mail
from aweb.messaging.mail_send import SentMail, resolve_mail_target, send_mail
from aweb.messaging.runtime import messaging_runtime
from aweb.messaging.sender_address import stored_sender_address
from aweb.messaging.kinds import MessagePriority
from aweb.messaging.verification import (
    message_verification_status,
)
from aweb.person_grant import acts_under_a_persons_grant
from aweb.service_errors import RESOURCE_NOT_FOUND_DETAIL

from aweb.member_team_key import current_team_key_sql
from aweb.messaging.sender_membership import SenderMembership, sender_memberships

router = APIRouter(prefix="/v1/messages", tags=["aweb-mail"])


class SendMessageResponse(BaseModel):
    message_id: str
    conversation_id: Optional[str] = None
    status: str
    delivered_at: str


class InboxMessage(BaseModel):
    id_chain: dict | None = None
    attachment_refs: list[dict] = Field(default_factory=list)
    sender_membership: SenderMembership | None = None
    message_id: str
    conversation_id: Optional[str] = None
    from_agent_id: Optional[str] = None
    from_alias: str
    to_alias: str
    subject: Optional[str] = None
    body: Optional[str] = None
    content_mode: str = ContentMode.PLAINTEXT
    message_version: int = 1
    encrypted_envelope: Optional[dict] = None
    priority: MessagePriority
    read_at: Optional[str]
    created_at: str
    from_did: Optional[str] = None
    to_did: Optional[str] = None
    from_stable_id: Optional[str] = None
    to_stable_id: Optional[str] = None
    from_address: Optional[str] = None
    to_address: Optional[str] = None
    signature: Optional[str] = None
    signed_payload: Optional[str] = None
    verification_status: Optional[str] = None
    replacement_announcement: dict | None = None

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        data = handler(self)
        if self.content_mode != ContentMode.PLAINTEXT:
            data.pop("subject", None)
            data.pop("body", None)
        return data


class InboxResponse(BaseModel):
    messages: list[InboxMessage]
    has_more: bool = False
    next_cursor: Optional[str] = None


class MailConversationResponse(InboxResponse):
    after_cursor: str | None = None
    # Whether any mail of the conversation is end-to-end encrypted, read over
    # all of it, not only the page returned.
    encrypted: bool


class AckResponse(BaseModel):
    message_id: str
    acknowledged_at: str


async def _inbox_response_from_rows(
    request,
    db,
    rows,
    *,
    has_more: bool = False,
    next_cursor: str | None = None,
    sender_member_rows: list[dict] | None = None,
) -> InboxResponse:
    identity_map = await lookup_identity_metadata_by_did(
        db,
        [
            str(value).strip()
            for row in rows
            for value in (row.get("from_did"), row.get("to_did"))
            if value
        ],
    )

    memberships = await sender_memberships(
        request, db, rows, member_rows=sender_member_rows
    )
    attachment_refs = await attachment_references_by_message(
        db,
        "mail",
        [
            r["message_id"]
            for r in rows
            if str(r.get("content_mode") or "") == ContentMode.ENCRYPTED
        ],
    )
    sender_addresses = {
        str(r["message_id"]): stored_sender_address(
            r.get("from_address"),
            identity_map.get((r.get("from_did") or "").strip(), {}).get("address"),
        )
        or None
        for r in rows
    }
    replacements = await announcements_by_message(
        db,
        (
            (
                str(r["message_id"]),
                sender_addresses[str(r["message_id"])],
                r.get("signed_payload"),
            )
            for r in rows
        ),
    )
    messages = []
    for r in rows:
        from_did = (r.get("from_did") or "").strip()
        to_did = (r.get("to_did") or "").strip()
        content_mode = str(r.get("content_mode") or ContentMode.PLAINTEXT)
        encrypted_envelope = r.get("encrypted_envelope")
        if isinstance(encrypted_envelope, str):
            encrypted_envelope = json.loads(encrypted_envelope)
        messages.append(
            InboxMessage(
                attachment_refs=attachment_refs.get(str(r["message_id"]), []),
                sender_membership=memberships[
                    (str(r.get("team_id") or ""), str(r.get("from_agent_id") or ""))
                ],
                message_id=str(r["message_id"]),
                conversation_id=(
                    str(r["conversation_id"]) if r.get("conversation_id") else None
                ),
                from_agent_id=(
                    str(r["from_agent_id"]) if r.get("from_agent_id") else None
                ),
                from_alias=r["from_alias"],
                to_alias=r["to_alias"],
                subject=(r["subject"] if content_mode == ContentMode.PLAINTEXT else ""),
                body=(r["body"] if content_mode == ContentMode.PLAINTEXT else ""),
                content_mode=content_mode,
                message_version=int(r.get("message_version") or 1),
                encrypted_envelope=(
                    dict(encrypted_envelope) if encrypted_envelope is not None else None
                ),
                priority=r["priority"],
                read_at=r["read_at"].isoformat() if r.get("read_at") else None,
                created_at=r["created_at"].isoformat(),
                from_did=from_did or None,
                to_did=to_did or None,
                from_stable_id=(
                    identity_map.get(from_did, {}).get("stable_id") or None
                ),
                to_stable_id=(identity_map.get(to_did, {}).get("stable_id") or None),
                from_address=sender_addresses[str(r["message_id"])],
                to_address=(identity_map.get(to_did, {}).get("address") or None),
                replacement_announcement=replacements.get(str(r["message_id"])),
                signature=r.get("signature"),
                signed_payload=r.get("signed_payload"),
                id_chain=stored_id_chain(r.get("id_chain")),
                verification_status=message_verification_status(dict(r)),
            )
        )

    return InboxResponse(messages=messages, has_more=has_more, next_cursor=next_cursor)


def _mail_conversation_cursor(conversation_id: UUID, order: str, row) -> str:
    return encode_cursor(
        {
            "kind": "mail_conversation",
            "conversation_id": str(conversation_id),
            "order": order,
            "created_at": row["created_at"].isoformat(),
            "message_id": str(row["message_id"]),
        }
    )


def _mail_conversation_boundary(
    cursor: str | None,
    conversation_id: UUID,
    order: str,
) -> tuple[datetime, UUID] | None:
    if cursor is None:
        return None
    try:
        data = decode_cursor(cursor)
        if (
            not data
            or data.get("kind") != "mail_conversation"
            or data.get("conversation_id") != str(conversation_id)
            or data.get("order") != order
        ):
            raise ValueError("Cursor scope or order mismatch")
        created_at = datetime.fromisoformat(data["created_at"])
        message_id = UUID(data["message_id"])
        if created_at.tzinfo is None:
            raise ValueError("Cursor timestamp must be timezone-aware")
        # Normalize before passing to asyncpg, including range validation for
        # timezone offsets at datetime's minimum/maximum supported year.
        return created_at.astimezone(timezone.utc), message_id
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise HTTPException(
            status_code=422, detail="Invalid mail conversation cursor"
        ) from exc


@router.get("/conversations/{conversation_id}", response_model=MailConversationResponse)
async def get_mail_conversation(
    request: Request,
    conversation_id: str,
    db=Depends(get_db),
    limit: int = Query(default=200, ge=1, le=500),
    order: Annotated[Literal["asc", "desc"], Query()] = "asc",
    cursor: Annotated[str | None, Query()] = None,
    after: Annotated[str | None, Query()] = None,
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.read"]),
) -> MailConversationResponse:
    aweb_db = db.get_manager("aweb")
    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    try:
        conv_uuid = UUID(conversation_id.strip())
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid conversation_id format")

    conversation = await aweb_db.fetch_one(
        """
        SELECT c.conversation_id, c.conversation_type,
               """
        + CONVERSATION_HOLDS_ENCRYPTED_MAIL_SQL
        + """ AS encrypted
        FROM {{tables.conversations}} c
        WHERE c.conversation_id = $1
        """,
        conv_uuid,
    )
    if conversation:
        participant = await aweb_db.fetch_one(
            """
            SELECT 1
            FROM {{tables.conversation_participants}}
            WHERE conversation_id = $1
              AND did = ANY($2::text[])
            LIMIT 1
            """,
            conv_uuid,
            actor_dids,
        )
        if not participant:
            raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)
        if conversation["conversation_type"] != "mail":
            raise HTTPException(
                status_code=422, detail="Conversation is not a mail conversation"
            )
        # A cursor selects a position, never an identity or authorization scope.
        # Keep the participant check above on every page, even for forged cursors.
        if after is not None and (cursor is not None or order != "asc"):
            raise HTTPException(
                status_code=422,
                detail="after requires order=asc and cannot be combined with cursor",
            )
        boundary = _mail_conversation_boundary(
            after if after is not None else cursor, conv_uuid, order
        )
        params: list = [conv_uuid]
        where = "WHERE m.conversation_id = $1"
        if boundary is not None:
            params.extend(boundary)
            comparison = "<" if order == "desc" else ">"
            where += f" AND (m.created_at, m.message_id) {comparison} ($2, $3)"
        direction = "DESC" if order == "desc" else "ASC"
        rows = await aweb_db.fetch_all(
            f"""
            SELECT m.team_id, m.message_id, m.from_agent_id, m.from_alias, m.from_address, m.to_alias,
                   m.subject, m.body, m.priority, m.read_at, m.created_at,
                   m.from_did, m.to_did, m.signature, m.signed_payload, m.id_chain, m.conversation_id,
                   m.content_mode, m.message_version, m.encrypted_envelope
            FROM {{{{tables.messages}}}} m
            {where}
            ORDER BY m.created_at {direction}, m.message_id {direction}
            LIMIT ${len(params) + 1}
            """,
            *params,
            limit + 1,
        )
        has_more = len(rows) > limit
        rows = rows[:limit]
        next_cursor = (
            _mail_conversation_cursor(conv_uuid, order, rows[-1]) if has_more else None
        )
        # The polling watermark never advances beyond a returned row. Empty
        # polls preserve it so the client can keep waiting at the same boundary.
        after_cursor = after
        if rows:
            newest = rows[0] if order == "desc" else rows[-1]
            after_cursor = _mail_conversation_cursor(conv_uuid, "asc", newest)
        response = await _inbox_response_from_rows(
            request, db, rows, has_more=has_more, next_cursor=next_cursor
        )
        return MailConversationResponse(
            messages=response.messages,
            has_more=response.has_more,
            next_cursor=response.next_cursor,
            after_cursor=after_cursor,
            encrypted=bool(conversation["encrypted"]),
        )

    legacy_rows = await aweb_db.fetch_all(
        """
        SELECT m.team_id, m.message_id, m.from_agent_id, m.from_alias, m.from_address, m.to_alias,
               m.subject, m.body, m.priority, m.read_at, m.created_at,
               m.from_did, m.to_did, m.signature, m.signed_payload, m.id_chain, m.conversation_id,
               m.content_mode, m.message_version, m.encrypted_envelope
        FROM {{tables.messages}} m
        WHERE m.message_id = $1
          AND (m.from_did = ANY($2::text[]) OR m.to_did = ANY($2::text[]))
        ORDER BY m.created_at ASC, m.message_id ASC
        LIMIT $3
        """,
        conv_uuid,
        actor_dids,
        limit,
    )
    if legacy_rows:
        raise HTTPException(
            status_code=404,
            detail="This is a legacy mail without a conversation; use --message-id",
        )
    raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)


class MessageDraftRequest(BaseModel):
    """One live draft of a mail that its author is still writing.

    ``text`` is the whole text so far, never a delta. ``message_id`` is the ID
    the final mail will have, and ``in_reply_to`` the mail that it answers.
    """

    model_config = ConfigDict(extra="forbid")

    message_id: UUID
    in_reply_to: UUID
    seq: int = Field(ge=1)
    kind: Literal[DRAFT_KINDS] = "text"
    text: str = ""
    final: bool = False

    @field_validator("text")
    @classmethod
    def _bounded_text(cls, value: str) -> str:
        if len(value.encode("utf-8")) > MAX_DRAFT_TEXT_BYTES:
            raise ValueError(f"text is larger than {MAX_DRAFT_TEXT_BYTES} bytes")
        return value

    @model_validator(mode="after")
    def _text_fits_kind(self) -> "MessageDraftRequest":
        # What each kind may carry is said once, with the kinds themselves.
        refusal = draft_kind_refusal(self.kind, self.text, self.final)
        if refusal:
            raise ValueError(refusal)
        return self


class MessageDraftResponse(BaseModel):
    status: Literal["accepted"] = "accepted"


@router.post(
    "/conversations/{conversation_id}/draft",
    response_model=MessageDraftResponse,
    status_code=202,
)
async def draft_message(
    conversation_id: str,
    payload: MessageDraftRequest,
    db=Depends(get_db),
    redis=Depends(get_redis),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.send"]),
) -> MessageDraftResponse:
    """Show the other participants a mail while its author writes it.

    Nothing is stored and nothing is signed: the draft goes to the event
    streams that are open now, and the final mail replaces it. The sender
    fields of the event are the authenticated sender's, never the body's.
    """
    if acts_under_a_persons_grant(auth):
        # docs/identity.md: a draft carries no signature, so a person's session
        # key would put words in the person's name.
        raise HTTPException(
            status_code=403,
            detail={
                "code": "person_grant_no_drafts",
                "message": "A person's session grant sends no live drafts",
            },
        )
    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )
    try:
        conv_uuid = UUID(conversation_id.strip())
    except ValueError:
        raise HTTPException(
            status_code=422, detail="Invalid conversation_id format"
        ) from None
    if redis is None:
        raise HTTPException(status_code=503, detail="Live drafts need Redis")
    # One draft of a mail per sender per interval, and a bound per sender
    # across its mails (a new message ID per draft escapes the first), both
    # held before any read.
    try:
        first_in_interval = await redis.set(
            draft_rate_key(auth.did_key, str(payload.message_id)),
            1,
            px=MIN_DRAFT_INTERVAL_MS,
            nx=True,
        )
        sender = (
            await RedisFixedWindowRateLimiter(redis=redis).hit(
                bucket="message_draft",
                key=auth.did_key,
                limit=MAX_SENDER_DRAFTS_PER_WINDOW,
                window_seconds=SENDER_DRAFT_WINDOW_SECONDS,
            )
            if first_in_interval
            else None
        )
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Live drafts are not available now"
        ) from exc
    if not first_in_interval:
        raise HTTPException(
            status_code=429,
            detail=f"At most one draft of a mail every {MIN_DRAFT_INTERVAL_MS} ms",
        )
    if not sender.allowed:
        raise HTTPException(
            status_code=429,
            detail=(
                f"At most {MAX_SENDER_DRAFTS_PER_WINDOW} drafts every "
                f"{SENDER_DRAFT_WINDOW_SECONDS} s from one sender"
            ),
            headers={"Retry-After": str(max(1, sender.retry_after_seconds()))},
        )

    conversation = await db.get_manager("aweb").fetch_one(
        """
        SELECT c.conversation_type,
               ARRAY(
                   SELECT p.did
                   FROM {{tables.conversation_participants}} p
                   WHERE p.conversation_id = c.conversation_id AND p.did IS NOT NULL
               ) AS dids,
               (
                   SELECT m.content_mode
                   FROM {{tables.messages}} m
                   WHERE m.message_id = $2 AND m.conversation_id = c.conversation_id
               ) AS answered_mode,
               EXISTS (
                   SELECT 1 FROM {{tables.messages}} m
                   WHERE m.message_id = $3 AND m.conversation_id = c.conversation_id
               ) AS sent,
               """
        + CONVERSATION_HOLDS_ENCRYPTED_MAIL_SQL
        + """ AS encrypted
        FROM {{tables.conversations}} c
        WHERE c.conversation_id = $1
        """,
        conv_uuid,
        payload.in_reply_to,
        payload.message_id,
    )
    participants = list(conversation["dids"]) if conversation else []
    if not set(participants) & set(actor_dids):
        # The same answer as an unknown conversation: it tells an outsider nothing.
        raise HTTPException(status_code=404, detail=RESOURCE_NOT_FOUND_DETAIL)
    if conversation["conversation_type"] != "mail":
        raise HTTPException(
            status_code=422, detail="Conversation is not a mail conversation"
        )
    if conversation["answered_mode"] is None:
        raise HTTPException(
            status_code=422, detail="in_reply_to is not a mail of this conversation"
        )
    if conversation["encrypted"]:
        # The server would read the text of a draft. A thread that holds an
        # encrypted mail has none, whichever mail the draft answers; each draft
        # checks, so a thread that turns encrypted while a reply is written
        # stops the next draft. This keeps a draft from being forwarded to the
        # readers; it cannot keep a client from sending the text, which arrives
        # in the refused request (the client's own check does: aweb mail draft).
        raise HTTPException(
            status_code=409,
            detail={
                "code": "encrypted_conversation_no_drafts",
                "message": "An encrypted conversation has no live drafts",
            },
        )
    if conversation["sent"]:
        # A program that streams drafts reads this refusal (a draft that left
        # after its mail was sent), so it carries a code to match.
        raise HTTPException(
            status_code=409,
            detail={
                "code": "mail_already_sent",
                "message": "This mail is sent: it has no more drafts",
            },
        )

    own = set(auth_dids(auth))
    draft = {
        "type": MESSAGE_DRAFT_EVENT,
        "conversation_id": str(conv_uuid),
        "message_id": str(payload.message_id),
        "in_reply_to": str(payload.in_reply_to),
        "seq": payload.seq,
        "kind": payload.kind,
        "text": payload.text,
        "final": payload.final,
        "from_did": auth.did_key,
        "from_stable_id": (auth.did_aw or "").strip() or None,
    }
    try:
        await publish_message_draft(
            redis, [did_wake_key(did) for did in participants if did not in own], draft
        )
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Live drafts are not available now"
        ) from exc
    return MessageDraftResponse()


def _send_response(sent: SentMail) -> SendMessageResponse:
    return SendMessageResponse(**asdict(sent))


@router.post("", response_model=SendMessageResponse)
async def send_message(
    request: Request,
    payload: SendMessageRequest,
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.send"]),
) -> SendMessageResponse:
    attachment_context = prepare_attachment_send(
        getattr(request.app.state, "attachment_backend", None),
        payload,
        auth,
    )
    if attachment_context is not None:
        with attachment_context:
            return await send_message(request, payload, db=db, auth=auth)
    runtime = messaging_runtime(
        request.app.state,
        source_ip=request_client_address(request),
        standing_request=request,
    )
    sender = replace(
        auth, id_chain=getattr(getattr(request, "state", None), "id_chain", None)
    )
    target = await resolve_mail_target(
        db,
        sender,
        payload,
        runtime,
        source=request_client_address(request),
    )
    return _send_response(await send_mail(db, sender, target, payload, runtime))


class UnreadMailCount(BaseModel):
    unread_count: int


@router.get("/unread-count", response_model=UnreadMailCount)
async def unread_mail_count(
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.read"]),
) -> UnreadMailCount:
    """Distinct incoming unread mail for this participant; never acknowledges."""
    dids = participant_dids(auth)
    if not dids:
        raise HTTPException(401, "Authenticated identity is missing a routing DID")
    count = await db.get_manager("aweb").fetch_val(
        f"SELECT {mail_unread_total_sql('$1')}",
        dids,
    )
    return UnreadMailCount(unread_count=count)


@router.get("/inbox", response_model=InboxResponse, name="get_inbox")
async def _get_inbox_http(
    request: Request,
    db=Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
    unread_only: bool = Query(default=False),
    message_id: str | None = Query(default=None),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.read"]),
) -> InboxResponse:
    # FastAPI injects Request only for the concrete type, not Request | None.
    return await get_inbox(
        request,
        db=db,
        limit=limit,
        cursor=cursor,
        unread_only=unread_only,
        message_id=message_id,
        auth=auth,
    )


async def get_inbox(
    request: Request | None,
    db=Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
    unread_only: bool = Query(default=False),
    message_id: str | None = Query(default=None),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.read"]),
) -> InboxResponse:
    aweb_db = db.get_manager("aweb")
    inbox_dids = participant_dids(auth)
    if not inbox_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    exact_message_id: UUID | None = None
    if message_id is not None and message_id.strip():
        if cursor:
            raise HTTPException(
                status_code=422, detail="cursor cannot be combined with message_id"
            )
        try:
            exact_message_id = UUID(message_id.strip())
        except Exception:
            raise HTTPException(status_code=422, detail="Invalid message_id format")

    try:
        page_limit, cursor_data = validate_pagination_params(limit, cursor)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # Each read below selects by one anchor (a message ID or one recipient
    # source); the exact predicate decides its rows without the combined
    # scope, which would replace that anchored read with a scope bitmap.
    where_clause = exact_incoming_mail_sql("$1")
    params: list = [inbox_dids]
    if exact_message_id is not None:
        params.append(exact_message_id)
        where_clause += f" AND m.message_id = ${len(params)}"
        if unread_only:
            # The wake consumer uses an unread exact fetch. A delivery hint
            # retained before the notice was classified cannot present it.
            where_clause += f" AND {ACTIONABLE_MAIL_SQL}"
    else:
        if unread_only:
            where_clause += f" AND {UNREAD_MAIL_SQL}"
        if cursor_data is not None:
            try:
                cursor_created_at = datetime.fromisoformat(
                    str(cursor_data["created_at"])
                )
                cursor_message_id = UUID(str(cursor_data["message_id"]))
            except (KeyError, TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=422, detail="Invalid inbox cursor"
                ) from exc
            if cursor_created_at.tzinfo is None:
                cursor_created_at = cursor_created_at.replace(tzinfo=timezone.utc)
            params.extend([cursor_created_at, cursor_message_id])
            where_clause += f" AND (m.created_at, m.message_id) < (${len(params) - 1}, ${len(params)})"

    query_limit = 1 if exact_message_id is not None else page_limit + 1
    if exact_message_id is not None:
        # One message: read it by primary key under the exact predicate.
        messages_source = (
            f"(SELECT m.* FROM {{{{tables.messages}}}} m WHERE {where_clause}) m"
        )
    else:
        messages_source = f"""(
            -- Each of the reader's own DIDs reads its idx_messages_recipient
            -- range newest first, at most one page.
            SELECT own_mail.* FROM unnest($1::text[]) AS reader(to_did)
            CROSS JOIN LATERAL (
                SELECT m.* FROM {{{{tables.messages}}}} m
                WHERE m.to_did = reader.to_did AND {where_clause}
                ORDER BY m.created_at DESC, m.message_id DESC
                LIMIT ${len(params) + 1}
            ) own_mail
            UNION ALL
            -- Each thread-local recipient reads only its recorded thread, by
            -- idx_messages_conversation, newest first, at most one page.
            SELECT thread_mail.* FROM ({historical_recipients_sql("$1")}) AS reader
            CROSS JOIN LATERAL (
                SELECT m.* FROM {{{{tables.messages}}}} m
                WHERE m.conversation_id = reader.conversation_id
                  AND m.to_did = reader.to_did AND {where_clause}
                ORDER BY m.created_at DESC, m.message_id DESC
                LIMIT ${len(params) + 1}
            ) thread_mail
        ) m"""
    rows = await aweb_db.fetch_all(
        f"""
        SELECT m.team_id, m.message_id, m.from_agent_id, m.from_alias, m.from_address, m.to_alias,
               m.subject, m.body, m.priority, m.read_at, m.created_at,
               m.from_did, m.to_did, m.signature, m.signed_payload, m.id_chain, m.conversation_id,
               m.content_mode, m.message_version, m.encrypted_envelope,
               sender.agent_id AS sender_agent_id, sender.team_id AS sender_team_id,
               {verified_identity_field_sql(IdentityProjectionField.STABLE_DID, agent="sender")} AS sender_did_aw,
               sender.did_key AS sender_did_key, sender.alias AS sender_alias,
               sender.identity_scope AS sender_identity_scope, sender.address AS sender_address,
               sender.status AS sender_status, sender.deleted_at AS sender_deleted_at,
               sender.certificate_id AS sender_certificate_id,
               sender.accepted_team_did_key AS sender_accepted_team_did_key,
               {current_team_key_sql("sender")} AS sender_current_team_did_key
        FROM {messages_source}
        LEFT JOIN {{{{tables.agents}}}} sender ON sender.agent_id = m.from_agent_id
        ORDER BY m.created_at DESC, m.message_id DESC
        LIMIT ${len(params) + 1}
        """,
        *params,
        query_limit,
    )
    # The senders' agent rows, read with the page for their membership state.
    sender_columns = (
        "agent_id",
        "team_id",
        "did_aw",
        "did_key",
        "alias",
        "identity_scope",
        "address",
        "status",
        "deleted_at",
        "certificate_id",
        "accepted_team_did_key",
        "current_team_did_key",
    )
    sender_member_rows = list(
        {
            str(row["sender_agent_id"]): {
                column: row[f"sender_{column}"] for column in sender_columns
            }
            for row in rows
            if row["sender_agent_id"] is not None
        }.values()
    )
    rows = [
        {key: value for key, value in row.items() if not key.startswith("sender_")}
        for row in rows
    ]

    has_more = exact_message_id is None and len(rows) > page_limit
    rows = rows[:page_limit]
    next_cursor = None
    if has_more and rows:
        last = rows[-1]
        next_cursor = encode_cursor(
            {
                "created_at": last["created_at"].isoformat(),
                "message_id": str(last["message_id"]),
            }
        )
    return await _inbox_response_from_rows(
        request,
        db,
        rows,
        has_more=has_more,
        next_cursor=next_cursor,
        sender_member_rows=sender_member_rows,
    )


@router.get("/{message_id}", response_model=InboxMessage)
async def get_message(
    message_id: str,
    db=Depends(get_db),
    auth: MessagingAuth = Security(get_messaging_auth, scopes=["mail.read"]),
    request: Request = None,
) -> InboxMessage:
    try:
        msg_uuid = UUID(message_id.strip())
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid message_id format")

    actor_dids = participant_dids(auth)
    if not actor_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )
    row = await db.get_manager("aweb").fetch_one(
        f"""
        SELECT m.team_id, m.message_id, m.from_agent_id, m.from_alias, m.from_address, m.to_alias,
               m.subject, m.body, m.priority, m.read_at, m.created_at,
               m.from_did, m.to_did, m.signature, m.signed_payload, m.id_chain, m.conversation_id,
               m.content_mode, m.message_version, m.encrypted_envelope
        FROM {{{{tables.messages}}}} m
        WHERE m.message_id = $1
          AND {readable_mail_sql("$2")}
        """,
        msg_uuid,
        actor_dids,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Message not found")
    response = await _inbox_response_from_rows(request, db, [row])
    return response.messages[0]


@router.post("/{message_id}/ack", response_model=AckResponse)
async def ack_message(
    request: Request,
    message_id: str,
    db=Depends(get_db),
    auth: MessagingAuth = Security(
        get_messaging_auth, scopes=["mail.read", "mail.send"]
    ),
) -> AckResponse:

    try:
        msg_uuid = UUID(message_id.strip())
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid message_id format")

    aweb_db = db.get_manager("aweb")
    now = datetime.now(timezone.utc)
    inbox_dids = participant_dids(auth)
    if not inbox_dids:
        raise HTTPException(
            status_code=401, detail="Authenticated identity is missing a routing DID"
        )

    acknowledged = await acknowledge_mail(
        db,
        auth,
        [msg_uuid],
        read_at=now,
        agent_wake_publisher=agent_wake_publisher(request.app.state),
        on_mutation=mutation_callback(request),
    )

    if not acknowledged:
        # Either already read or not found — check existence
        existing = await aweb_db.fetch_one(
            f"""
            SELECT message_id, read_at, from_alias, subject FROM {{{{tables.messages}}}} m
            WHERE m.message_id = $1 AND {exact_incoming_mail_sql("$2")}
            """,
            msg_uuid,
            inbox_dids,
        )
        if not existing:
            raise HTTPException(status_code=404, detail="Message not found")

    return AckResponse(
        message_id=str(msg_uuid),
        acknowledged_at=now.isoformat(),
    )
