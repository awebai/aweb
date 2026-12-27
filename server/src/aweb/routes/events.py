"""Per-agent SSE event stream — lightweight wake signals."""

from __future__ import annotations

from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql
from aweb.messaging.kinds import ContentMode
from aweb.messaging.mail_attribution import exact_incoming_mail_sql
from aweb.messaging.mail_summary import mail_unread_total_sql
from aweb.messaging.thread_notices import UNREAD_MAIL_SQL
from aweb.messaging.participant_succession import (
    MailSuccessionScope,
    load_mail_succession_scope,
)

import asyncio
import json
import logging
import random
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from time import monotonic
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from aweb.app_events import (
    AppEventRecord,
    AppEventSubscription,
    current_app_events_for_agent,
    delete_app_event_subscription,
    emit_app_event,
    list_app_event_subscriptions,
    upsert_app_event_subscription,
    verify_app_event_auth,
)
from aweb.agent_wake import (
    agent_wake_key,
    agent_wake_publisher,
    agent_wake_scope,
    did_wake_key,
    read_wake_marks,
)
from aweb.deps import get_db, get_redis
from aweb.identity_metadata import (
    lookup_identity_metadata_by_did,
    routable_chat_address,
)
from aweb.messaging.chat import (
    PENDING_PAGE_DEFAULT,
    get_pending_conversations,
    read_wait_resume_candidates,
)
from aweb.messaging.sender_address import stored_sender_address
from aweb.messaging.waiting import get_waiting_agents, get_waiting_agents_by_session
from aweb.internal_auth import parse_internal_auth_context, resolve_internal_actor
from aweb.grant_streams import (
    STREAM_AUTHORITY_RECHECK_SECONDS,
    STREAM_MAX_DURATION_SECONDS,
    agent_event_allowed,
    clamp_deadline_to_grant,
    NeverGrantStreamGuard,
    grant_expiry_reason,
    grant_terminal_sse,
    require_valid_stream_grant,
)
from aweb.service_errors import ServiceError
from aweb.recipient_changes import (
    CHANGE_RETENTION_DAYS,
    decode_change_cursor,
    encode_change_cursor,
    oldest_change_position_time,
    read_change_heads,
    read_recipient_changes,
)
from aweb.team_auth_deps import (
    TeamIdentity,
    get_team_identity,
    team_identity_with_grant_scope,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/events", tags=["aweb-events"])

EVENTS_RECONCILE_INTERVAL = 15.0  # seconds between wake-counter reconciles
EVENTS_SNAPSHOT_RETRY_INITIAL = 1.0  # first retry delay after a failed snapshot
EVENTS_SNAPSHOT_FAILURE_WINDOW = 30.0  # tolerate bursts; terminate only after >30s
EVENTS_SNAPSHOT_MAX_BACKOFF = 5.0  # cap snapshot retry delay
EVENTS_HEARTBEAT_INTERVAL = 30.0  # seconds between idle SSE heartbeat comments
CONTROL_SIGNAL_BATCH = 10  # control signals consumed per read; a full batch reads again

# Snapshot and emission order, and the field each kind's events are keyed by.
STREAM_KINDS = ("mail", "chat", "control", "app")
_STREAM_KEY_FIELDS = {
    "mail": "message_id",
    "chat": "session_id",
    "app": "event_id",
}


class AppEventEmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(..., min_length=1, max_length=256)
    resource_ref: str | None = Field(None, max_length=1024)
    delivery_intent: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class AppEventEmitResponse(BaseModel):
    event_id: str
    team_id: str
    app_id: str
    type: str
    resource_ref: str | None = None
    delivery_intent: str
    created_at: str


class AppEventSubscriptionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(..., min_length=1, max_length=256)
    resource_ref: str | None = Field(None, max_length=1024)
    delivery_intent: str | None = None


class AppEventSubscriptionResponse(BaseModel):
    subscription_id: str
    team_id: str
    agent_id: str
    type: str
    resource_ref: str | None = None
    delivery_intent: str
    created_at: str
    updated_at: str


class AppEventSubscriptionsResponse(BaseModel):
    subscriptions: list[AppEventSubscriptionResponse]


def _parse_deadline(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _mail_wake_mode(priority: str | None) -> str:
    normalized = (priority or "normal").strip().lower()
    if normalized in {"high", "urgent"}:
        return "prompt"
    return "idle"


def _chat_wake_mode(*, sender_waiting: bool) -> str:
    return "interrupt" if sender_waiting else "prompt"


def _app_event_response(record: AppEventRecord) -> AppEventEmitResponse:
    return AppEventEmitResponse(
        event_id=record.event_id,
        team_id=record.team_id,
        app_id=record.app_id,
        type=record.event_type,
        resource_ref=record.resource_ref,
        delivery_intent=record.delivery_intent,
        created_at=record.created_at,
    )


def _subscription_response(
    subscription: AppEventSubscription,
) -> AppEventSubscriptionResponse:
    return AppEventSubscriptionResponse(
        subscription_id=subscription.subscription_id,
        team_id=subscription.team_id,
        agent_id=subscription.agent_id,
        type=subscription.event_type,
        resource_ref=subscription.resource_ref,
        delivery_intent=subscription.delivery_intent,
        created_at=subscription.created_at,
        updated_at=subscription.updated_at,
    )


async def _subscription_read_identity(request: Request, db) -> tuple[str, str]:
    internal = parse_internal_auth_context(request)
    if internal is not None:
        actor = await resolve_internal_actor(db.get_manager("aweb"), internal)
        if not actor:
            raise HTTPException(status_code=403, detail="Agent not connected")
        return internal["team_id"], str(actor["agent_id"])
    identity = await get_team_identity(request, db)
    return identity.team_id, identity.agent_id


async def _current_actionable_mail(
    aweb_db,
    *,
    inbox_dids: list[str],
    mail_scope: MailSuccessionScope | None,
    message_id: UUID | None = None,
) -> list[dict[str, Any]]:
    """Read a specific unread incoming message or a bounded inbox snapshot."""
    mail_columns = """
        m.message_id, m.conversation_id, m.from_did, m.from_alias,
        m.from_address, m.subject, m.priority, m.created_at,
        m.content_mode, m.message_version
    """
    incoming = exact_incoming_mail_sql("$1")
    if message_id is None:
        assert mail_scope is not None
        recipient_dids = list(dict.fromkeys([*inbox_dids, *mail_scope.recipient_dids]))
        window = f"""
            SELECT inbox.*
            FROM unnest($2::text[]) AS candidate(did)
            CROSS JOIN LATERAL (
                SELECT {mail_columns}
                FROM {{{{tables.messages}}}} m
                WHERE m.to_did = candidate.did
                  AND {UNREAD_MAIL_SQL}
                  AND {incoming}
                ORDER BY m.created_at DESC, m.message_id DESC
                LIMIT 51
            ) inbox
            ORDER BY created_at DESC, message_id DESC
            LIMIT 50
        """
        selection = recipient_dids
    else:
        window = f"""
            SELECT {mail_columns}
            FROM {{{{tables.messages}}}} m
            WHERE m.message_id = $2
              AND {UNREAD_MAIL_SQL}
              AND {incoming}
        """
        selection = message_id
    rows = await aweb_db.fetch_all(
        f"""
        WITH windowed AS MATERIALIZED ({window})
        SELECT message_id, COALESCE(conversation_id, message_id)::text AS conversation_id,
               from_did, from_alias, from_address, subject, priority, content_mode,
               message_version, created_at, {mail_unread_total_sql("$1")} AS unread_count
        FROM windowed
        ORDER BY created_at ASC, message_id ASC
        """,
        inbox_dids,
        selection,
    )
    sender_map = await lookup_identity_metadata_by_did(
        aweb_db,
        [str(row["from_did"]).strip() for row in rows if row.get("from_did")],
    )
    return [
        {
            "type": "actionable_mail",
            "message_id": str(r["message_id"]),
            "conversation_id": str(r["conversation_id"]),
            "from_alias": r["from_alias"],
            "from_did": (r.get("from_did") or "").strip(),
            "from_stable_id": sender_map.get((r.get("from_did") or "").strip(), {}).get(
                "stable_id", ""
            ),
            "from_address": stored_sender_address(
                r.get("from_address"),
                sender_map.get((r.get("from_did") or "").strip(), {}).get("address")
                or r["from_alias"],
            )
            or "",
            "subject": ""
            if r.get("content_mode") == ContentMode.ENCRYPTED
            else (r["subject"] or ""),
            "priority": (r.get("priority") or "normal").strip().lower(),
            "content_mode": r.get("content_mode") or ContentMode.PLAINTEXT,
            "message_version": int(r.get("message_version") or 1),
            "encrypted": r.get("content_mode") == ContentMode.ENCRYPTED,
            "unread_count": int(r.get("unread_count") or 0),
            "wake_mode": _mail_wake_mode(r.get("priority")),
            "created_at": r["created_at"].astimezone(timezone.utc).isoformat(),
        }
        for r in rows
    ]


def _identity_dids(
    viewer: dict[str, Any] | None, identity: TeamIdentity | None = None
) -> list[str]:
    dids: list[str] = []
    for value in (
        (getattr(identity, "did_aw", None) or "").strip(),
        (getattr(identity, "did_key", None) or "").strip(),
        (viewer.get("did_aw") if viewer else "") or "",
        (viewer.get("did_key") if viewer else "") or "",
    ):
        value = value.strip()
        if value and value not in dids:
            dids.append(value)
    return dids


ChatWaitingState = dict[str, tuple[tuple[str, ...], bool, bool]]


async def _chat_waiting_state(
    redis, *, viewer_dids: list[str], other_dids: dict[str, list[str]]
) -> ChatWaitingState:
    """Per pending session: its other participants, whether the viewer waits in
    it, and whether another participant waits in it. Read from Redis only."""
    viewer_waiting = await get_waiting_agents_by_session(
        redis,
        {session_id: viewer_dids for session_id in other_dids},
    )
    state: ChatWaitingState = {}
    for session_id, others in other_dids.items():
        state[session_id] = (
            tuple(others),
            bool(viewer_waiting.get(session_id)),
            bool(await get_waiting_agents(redis, session_id, others)),
        )
    return state


async def _chat_waiting_changed(
    redis, *, viewer_dids: list[str], held: ChatWaitingState
) -> bool:
    if not held:
        return False
    current = await _chat_waiting_state(
        redis,
        viewer_dids=viewer_dids,
        other_dids={
            session_id: list(others) for session_id, (others, _, _) in held.items()
        },
    )
    return current != held


async def _current_actionable_chat(
    db,
    redis,
    *,
    participant_dids: list[str],
    viewer_team_id: str | None,
    participant_agent_id: str | None = None,
    waiting_state: ChatWaitingState | None = None,
    session_id: UUID | None = None,
    resume_page: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Return the current actionable unread chat state for an identity.

    ``waiting_state``, when given, receives the Redis waiting state the
    result depended on, so a stream can notice when only that state changes.
    """
    pending_by_session: dict[str, dict[str, Any]] = {}
    viewer_did_set = set(participant_dids)
    if resume_page is None:
        for participant_did in participant_dids:
            # The newest page of maintained state (aweb-aegq.4.10).
            pending = await get_pending_conversations(
                db,
                participant_did=participant_did,
                participant_agent_id=participant_agent_id,
                limit=PENDING_PAGE_DEFAULT,
                **({"session_id": session_id} if session_id is not None else {}),
            )
            for item in pending[:PENDING_PAGE_DEFAULT]:
                pending_by_session.setdefault(item["session_id"], item)
    else:
        pending_by_session = {item["session_id"]: item for item in resume_page}
    actionable: list[dict[str, Any]] = []
    participant_identity_map = await lookup_identity_metadata_by_did(
        db,
        [
            did
            for item in pending_by_session.values()
            for did in list(item.get("participant_dids", []) or [])
            + (
                [(item.get("last_from_did") or "").strip()]
                if item.get("last_from_did")
                else []
            )
        ],
    )
    state = await _chat_waiting_state(
        redis,
        viewer_dids=participant_dids,
        other_dids={
            session_id: [
                did
                for did in item.get("participant_dids", [])
                if did not in viewer_did_set
            ]
            for session_id, item in pending_by_session.items()
        },
    )
    if waiting_state is not None:
        if resume_page is None:
            if session_id is None:
                waiting_state.clear()
            else:
                waiting_state.pop(str(session_id), None)
            waiting_state.update(state)
        else:
            waiting_state.update(
                (key, item) for key, item in state.items() if item[1] or item[2]
            )
    for item in pending_by_session.values():
        _, recipient_waiting, sender_waiting = state[item["session_id"]]
        # A recipient already waiting in this session receives chat in-process.
        # Leave unread state untouched so a later snapshot can wake after they leave.
        if recipient_waiting:
            continue
        last_activity = item.get("last_activity")
        from_address = stored_sender_address(
            item.get("last_from_address"),
            routable_chat_address(
                participant_identity_map.get(
                    (item.get("last_from_did") or "").strip(), {}
                ),
                viewer_team_id,
                item.get("last_from") or "",
            ),
        )
        actionable.append(
            {
                "type": "actionable_chat",
                "session_id": item["session_id"],
                "conversation_id": item["session_id"],
                "participants": list(item.get("participants") or []),
                "participant_addresses": [
                    (address or "").strip()
                    or routable_chat_address(
                        participant_identity_map.get((did or "").strip(), {}),
                        viewer_team_id,
                        alias or "",
                    )
                    for did, alias, address in zip(
                        list(item.get("participant_dids") or []),
                        list(item.get("participants") or []),
                        list(item.get("participant_addresses") or []),
                        strict=False,
                    )
                    if (did or "").strip() not in viewer_did_set
                ],
                "from_alias": item.get("last_from") or "",
                "from_did": (item.get("last_from_did") or "").strip(),
                "from_stable_id": participant_identity_map.get(
                    (item.get("last_from_did") or "").strip(), {}
                ).get("stable_id", ""),
                "from_address": from_address,
                "last_from": item.get("last_from") or "",
                "last_from_address": from_address,
                "last_message": item.get("last_message") or "",
                "last_activity": (
                    last_activity.astimezone(timezone.utc).isoformat()
                    if last_activity
                    else ""
                ),
                "unread_count": int(item.get("unread_count") or 0),
                "sender_waiting": sender_waiting,
                "wake_mode": _chat_wake_mode(sender_waiting=sender_waiting),
            }
        )
    return actionable


def _index_events(
    events: list[dict[str, Any]], *, key_field: str
) -> dict[str, dict[str, Any]]:
    return {str(evt[key_field]): evt for evt in events}


def _new_or_changed_events(
    current: list[dict[str, Any]],
    previous: dict[str, dict[str, Any]],
    *,
    key_field: str,
    ignored_fields: frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    changed: list[dict[str, Any]] = []
    for evt in current:
        key = str(evt[key_field])
        previous_event = previous.get(key)
        if previous_event is None or {
            field: value
            for field, value in previous_event.items()
            if field not in ignored_fields
        } != {
            field: value for field, value in evt.items() if field not in ignored_fields
        }:
            changed.append(evt)
    return changed


def _new_or_changed_mail_events(
    current: list[dict[str, Any]],
    previous: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    changed = _new_or_changed_events(
        current,
        previous,
        key_field="message_id",
        ignored_fields=frozenset({"unread_count"}),
    )
    if changed:
        return changed

    # Actionable mail is ordered oldest-to-newest, so a count-only change uses
    # the newest current row as its single deterministic representative.
    for evt in reversed(current):
        previous_event = previous.get(str(evt["message_id"]))
        if previous_event is not None and previous_event.get("unread_count") != evt.get(
            "unread_count"
        ):
            return [evt]
    return []


async def _poll_control_signals(
    aweb_db,
    *,
    team_id: str,
    agent_id: UUID,
    signal_id: UUID | None = None,
) -> list[dict]:
    """Consume and return pending control signals for this agent.

    At-most-once delivery: signals are marked consumed atomically with the read.
    If the connection drops before the client receives the SSE frame, the signal
    is lost.  Acceptable for wake-signal semantics where clients re-fetch state
    after reconnecting.
    """
    rows = await aweb_db.fetch_all(
        """
        UPDATE {{tables.control_signals}}
        SET consumed_at = NOW()
        WHERE consumed_at IS NULL AND signal_id IN (
            SELECT signal_id FROM {{tables.control_signals}}
            WHERE team_id = $1
              AND target_agent_id = $2
              AND consumed_at IS NULL
              AND ($4::uuid IS NULL OR signal_id = $4)
            ORDER BY created_at ASC
            LIMIT $3
        )
        RETURNING signal_id, signal_type, created_at
        """,
        team_id,
        agent_id,
        CONTROL_SIGNAL_BATCH,
        signal_id,
    )
    return [
        {
            "type": f"control_{r['signal_type']}",
            "signal_id": str(r["signal_id"]),
        }
        for r in rows
    ]


def _sse_frame(evt: dict[str, Any]) -> str:
    return f"event: {evt['type']}\ndata: {json.dumps(evt)}\n\n"


def _stream_wake_keys(identity: TeamIdentity, viewer_dids: list[str]) -> list[str]:
    keys = [did_wake_key(did) for did in viewer_dids]
    keys.append(agent_wake_key(identity.agent_id))
    return keys


async def _read_stream_marks(
    redis, keys: list[str]
) -> dict[tuple[str, str], str | None] | None:
    """The stream's wake counters, or None when Redis cannot answer."""
    if redis is None:
        return None
    try:
        return await read_wake_marks(redis, keys)
    except Exception:
        logger.warning(
            "Agent wake counters unavailable; reconciling from Postgres", exc_info=True
        )
        return None


def _moved_kinds(
    marks: dict[tuple[str, str], str | None] | None,
    current: dict[tuple[str, str], str | None] | None,
) -> set[str]:
    """Kinds whose counter moved; every kind when either side is unknown."""
    if marks is None or current is None:
        return set(STREAM_KINDS)
    return {mark[1] for mark, value in current.items() if value != marks.get(mark)}


@asynccontextmanager
async def _wake_subscription(
    hub, keys: list[str], draft_keys: list[str], *, sequenced=False
):
    if hub is None:
        yield None
        return
    options = {"sequenced": True} if sequenced else {}
    async with hub.subscribe(keys, draft_keys=draft_keys, **options) as subscription:
        yield subscription


async def _wait_for_wake(subscription, timeout: float) -> None:
    if timeout <= 0:
        return
    if subscription is None:
        await asyncio.sleep(timeout)
        return
    try:
        await asyncio.wait_for(subscription.wait(), timeout)
    except TimeoutError:
        pass


async def _sequenced_events(
    *,
    aweb_db,
    redis,
    identity: TeamIdentity,
    deadline: datetime,
    after: str,
    viewer_dids: list[str],
    subscription,
    guard,
    snapshot,
    resume_chat,
    changes,
    previous,
    chat_waiting: ChatWaitingState,
) -> AsyncIterator[str]:
    keys = _stream_wake_keys(identity, viewer_dids)
    positions = decode_change_cursor(after, keys)
    resume_positions = positions.copy() if positions is not None else None
    last_checkpoint = None
    next_waiting_poll = monotonic() + EVENTS_RECONCILE_INTERVAL
    # The journal is read when a wake says so, or a counter moved whose wake was
    # lost: an idle stream asks Redis alone.
    due, marks = True, None
    next_marks = monotonic() + EVENTS_RECONCILE_INTERVAL
    bootstrap_closed = False

    async def chat_state(session_id: UUID):
        state = (await snapshot({"chat"}, session_id=session_id))["chat"]
        key = str(session_id)
        old = previous["chat"]
        emitted = _new_or_changed_events(state, old, key_field="session_id")
        old.pop(key, None)
        old.update(_index_events(state, key_field="session_id"))
        return emitted

    async def project(change):
        kind = change.kind
        if kind == "passive_mail":
            return []
        if kind in ("mail", "mail_read"):
            if not agent_event_allowed(identity, {"type": "actionable_mail"}):
                return []
            if kind == "mail":
                frames = (await snapshot({"mail"}, message_id=change.item_id))["mail"]
                old = previous["mail"]
                emitted = _new_or_changed_mail_events(frames, old)
                old.update(_index_events(frames, key_field="message_id"))
                return emitted
            current = await snapshot({"mail"})
            # On a resumed stream, the recipient already has its prior view.
            # Reconcile just the legacy representative for a count-only change.
            if not previous["mail"]:
                previous["mail"] = _index_events(
                    current["mail"], key_field="message_id"
                )
                return current["mail"][-1:]
            return changes(current)
        if kind in ("chat", "chat_read", "chat_session"):
            if not agent_event_allowed(identity, {"type": "actionable_chat"}):
                return []
            session_id = change.conversation_id
            return await chat_state(session_id) if session_id is not None else []
        if (
            change.team_id != identity.team_id
            or str(change.actor_id) != identity.agent_id
        ):
            return []
        if kind == "control":
            return await _poll_control_signals(
                aweb_db,
                team_id=identity.team_id,
                agent_id=UUID(identity.agent_id),
                signal_id=change.item_id,
            )
        if kind in ("app_event", "app_subscription") and agent_event_allowed(
            identity,
            {"type": "app_event"},
        ):
            return await current_app_events_for_agent(
                aweb_db,
                team_id=identity.team_id,
                agent_id=identity.agent_id,
                **(
                    {"event_id": change.item_id}
                    if kind == "app_event"
                    else {"subscription_id": change.item_id}
                ),
            )
        return []

    async def bootstrap(heads):
        # Take the head before opening the maintained state view. Commits
        # during the reset then remain in replay; snapshot overlap is harmless.
        nonlocal bootstrap_closed
        current = await snapshot(set(STREAM_KINDS))
        while True:
            reason = await guard.reason()
            if reason:
                bootstrap_closed = True
                yield grant_terminal_sse(reason)
                return
            if datetime.now(timezone.utc) >= deadline:
                bootstrap_closed = True
                return
            for event in changes(current):
                if agent_event_allowed(identity, event):
                    yield _sse_frame(event)
            if len(current.get("control", ())) < CONTROL_SIGNAL_BATCH:
                break
            current = await snapshot({"control"})
        yield _sse_frame(
            {"type": "cursor", "cursor": encode_change_cursor(heads), "reset": True}
        )

    if positions is None:
        positions = await read_change_heads(aweb_db, keys)
        async for frame in bootstrap(positions):
            yield frame
        if bootstrap_closed:
            return
        last_checkpoint = encode_change_cursor(positions)
    while datetime.now(timezone.utc) < deadline:
        reason = await guard.reason()
        if reason:
            yield grant_terminal_sse(reason)
            return
        if due:
            # Before the journal, so that a change in between is read again.
            marks = await _read_stream_marks(redis, keys)
            page = await read_recipient_changes(aweb_db, positions)
            if page.reset:
                resume_positions = None
                positions = page.heads
                async for frame in bootstrap(positions):
                    yield frame
                if bootstrap_closed:
                    return
                last_checkpoint = encode_change_cursor(positions)
                continue
            if resume_positions is not None:
                # Apply the correction frames before any newer journal checkpoint.
                # A disconnect between frames must resume with the original bound.
                if agent_event_allowed(identity, {"type": "actionable_chat"}):
                    anchor = await oldest_change_position_time(
                        aweb_db, resume_positions
                    )
                    retained_since = datetime.now(timezone.utc) - timedelta(
                        days=CHANGE_RETENTION_DAYS
                    )
                    # A checkpoint can arrive after a wait expires and before the
                    # stream reconciles it. Include waits from that stream's lifetime.
                    after_wait = max(
                        anchor or retained_since, retained_since
                    ) - timedelta(seconds=STREAM_MAX_DURATION_SECONDS)
                    async for current in resume_chat(after_wait):
                        reason = await guard.reason()
                        if reason:
                            yield grant_terminal_sse(reason)
                            return
                        if datetime.now(timezone.utc) >= deadline:
                            return
                        for event in _new_or_changed_events(
                            current, previous["chat"], key_field="session_id"
                        ):
                            if agent_event_allowed(identity, event):
                                yield _sse_frame(event)
                        previous["chat"].update(
                            _index_events(current, key_field="session_id")
                        )
                resume_positions = None
            for change in page.changes:
                reason = await guard.reason()
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                if datetime.now(timezone.utc) >= deadline:
                    return
                events = await project(change)
                reason = await guard.reason()
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                if datetime.now(timezone.utc) >= deadline:
                    return
                cursor = encode_change_cursor(
                    {**positions, change.recipient_key: change.seq}
                )
                visible = [evt for evt in events if agent_event_allowed(identity, evt)]
                for index, event in enumerate(visible):
                    frame = {
                        **event,
                        "recipient_key": change.recipient_key,
                        "seq": change.seq,
                    }
                    # A subscription can yield several events. Commit its cursor
                    # only after the last event, never across a partial delivery.
                    if index == len(visible) - 1:
                        frame["cursor"] = cursor
                    yield _sse_frame(frame)
                positions[change.recipient_key] = change.seq
                if visible:
                    last_checkpoint = cursor
            if any(positions[key] < seq for key, seq in page.heads.items()):
                continue
            reason = await guard.reason()
            if reason:
                yield grant_terminal_sse(reason)
                return
            cursor = encode_change_cursor(positions)
            if cursor != last_checkpoint:
                yield _sse_frame({"type": "cursor", "cursor": cursor})
                last_checkpoint = cursor
            due = False

        remaining = (deadline - datetime.now(timezone.utc)).total_seconds()
        if remaining <= 0:
            return
        await _wait_for_wake(subscription, min(EVENTS_RECONCILE_INTERVAL, remaining))
        reason = await guard.reason()
        if reason:
            yield grant_terminal_sse(reason)
            return
        if datetime.now(timezone.utc) >= deadline:
            return
        if subscription is None:
            due = True
        else:
            batch = subscription.take()
            for draft in batch.drafts:
                if agent_event_allowed(identity, draft):
                    yield _sse_frame(draft)
            due = batch.changed
            if not due and monotonic() >= next_marks:
                next_marks = monotonic() + EVENTS_RECONCILE_INTERVAL
                due = bool(_moved_kinds(marks, await _read_stream_marks(redis, keys)))
        if chat_waiting and monotonic() >= next_waiting_poll:
            next_waiting_poll = monotonic() + EVENTS_RECONCILE_INTERVAL
            waiting = await _chat_waiting_state(
                redis,
                viewer_dids=viewer_dids,
                other_dids={
                    session: list(value[0]) for session, value in chat_waiting.items()
                },
            )
            for session, state in waiting.items():
                if state != chat_waiting.get(session):
                    for event in await chat_state(UUID(session)):
                        if agent_event_allowed(identity, event):
                            yield _sse_frame({**event, "cursor": cursor})
        yield ": keepalive\n\n"


async def _sse_agent_events(
    *,
    request: Request,
    db,
    redis,
    team_id: str,
    agent_id: str,
    identity: TeamIdentity,
    deadline: datetime,
    wake_hub=None,
    after: str | None = None,
) -> AsyncIterator[str]:
    """Generate per-agent SSE actionable coordination events.

    State is read from Postgres at open, then again only for the kinds a wake
    names, or whose wake counter moved at the slow reconcile. Disconnects are
    found by the failed write of a heartbeat or event, not by probing.

    A live draft (``message_draft``) is the one event that is not state: it is
    passed on as it arrives, before any read, and it is never read again.
    """
    aweb_db = db.get_manager("aweb")
    aid = UUID(agent_id)
    viewer = await aweb_db.fetch_one(
        f"""
        SELECT {verified_identity_field_sql(IdentityProjectionField.STABLE_DID)} AS did_aw, did_key
        FROM {{{{tables.agents}}}}
        WHERE agent_id = $1 AND deleted_at IS NULL
        """,
        aid,
    )
    viewer_dids = _identity_dids(viewer, identity)
    if not viewer_dids:
        yield f"event: error\ndata: {json.dumps({'type': 'error', 'detail': 'identity incomplete'})}\n\n"
        return

    previous: dict[str, dict[str, dict[str, Any]]] = {kind: {} for kind in STREAM_KINDS}
    chat_waiting: ChatWaitingState = {}
    mail_scope: MailSuccessionScope | None = None

    async def snapshot(
        kinds: set[str],
        *,
        message_id: UUID | None = None,
        session_id: UUID | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Current events per kind; control signals are consumed by reading them."""
        current: dict[str, list[dict[str, Any]]] = {}
        if "mail" in kinds:
            nonlocal mail_scope
            if message_id is None and mail_scope is None:
                mail_scope = await load_mail_succession_scope(
                    aweb_db, viewer_dids=viewer_dids
                )
            current["mail"] = await _current_actionable_mail(
                aweb_db,
                inbox_dids=viewer_dids,
                mail_scope=mail_scope,
                **({"message_id": message_id} if message_id is not None else {}),
            )
        if "chat" in kinds:
            current["chat"] = await _current_actionable_chat(
                db,
                redis,
                participant_dids=viewer_dids,
                viewer_team_id=team_id,
                participant_agent_id=agent_id,
                waiting_state=chat_waiting,
                **({"session_id": session_id} if session_id is not None else {}),
            )
        if "control" in kinds:
            current["control"] = await _poll_control_signals(
                aweb_db, team_id=team_id, agent_id=aid
            )
        if "app" in kinds:
            current["app"] = await current_app_events_for_agent(
                aweb_db, team_id=team_id, agent_id=agent_id
            )
        return current

    async def resume_chat(after_wait: datetime):
        for did in viewer_dids:
            before = None
            while True:
                page = await read_wait_resume_candidates(
                    aweb_db,
                    participant_did=did,
                    limit=PENDING_PAGE_DEFAULT,
                    before=before,
                    after=after_wait,
                )
                if not page:
                    break
                candidates = page[:PENDING_PAGE_DEFAULT]
                session_ids = list(
                    dict.fromkeys(row["session_id"] for row in candidates)
                )
                pending = await get_pending_conversations(
                    db, participant_did=did, resume_session_ids=session_ids
                )
                yield await _current_actionable_chat(
                    db,
                    redis,
                    participant_dids=viewer_dids,
                    viewer_team_id=team_id,
                    waiting_state=chat_waiting,
                    resume_page=pending,
                )
                if len(page) <= PENDING_PAGE_DEFAULT:
                    break
                last = candidates[-1]
                before = (last["expires_at"], last["session_id"])

    def unfinished(current: dict[str, list[dict[str, Any]]]) -> set[str]:
        """Kinds this snapshot read only part of: a full control batch reads again."""
        if len(current.get("control", ())) >= CONTROL_SIGNAL_BATCH:
            return {"control"}
        return set()

    def changes(current: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        """Events to emit, in kind order; records each kind's new state."""
        emitted: list[dict[str, Any]] = []
        for kind in STREAM_KINDS:
            if kind not in current:
                continue
            events = current[kind]
            if kind == "control":
                emitted.extend(events)
                continue
            key_field = _STREAM_KEY_FIELDS[kind]
            if kind == "mail":
                emitted.extend(_new_or_changed_mail_events(events, previous[kind]))
            else:
                emitted.extend(
                    _new_or_changed_events(events, previous[kind], key_field=key_field)
                )
            previous[kind] = _index_events(events, key_field=key_field)
        return emitted

    async with _wake_subscription(
        wake_hub,
        _stream_wake_keys(identity, viewer_dids),
        [did_wake_key(did) for did in viewer_dids],
        sequenced=after is not None,
    ) as subscription:
        keys = list(subscription.keys) if subscription is not None else []
        marks = (
            await _read_stream_marks(redis, keys)
            if subscription is not None and after is None
            else None
        )

        yield ": keepalive\n\n"
        last_heartbeat_at = datetime.now(timezone.utc)

        yield f"event: connected\ndata: {json.dumps({'agent_id': agent_id, 'team_id': team_id})}\n\n"

        guard = NeverGrantStreamGuard(request, db, identity, grant_expiry_reason)
        reason = await guard.reason()
        if reason:
            yield grant_terminal_sse(reason)
            return

        if after is not None:
            async for frame in _sequenced_events(
                aweb_db=aweb_db,
                redis=redis,
                identity=identity,
                deadline=deadline,
                after=after,
                viewer_dids=viewer_dids,
                subscription=subscription,
                guard=guard,
                snapshot=snapshot,
                resume_chat=resume_chat,
                changes=changes,
                previous=previous,
                chat_waiting=chat_waiting,
            ):
                yield frame
            return

        opening = await snapshot(set(STREAM_KINDS))
        initial = changes(opening)

        reason = await guard.reason()
        if reason:
            yield grant_terminal_sse(reason)
            return
        # The caller deadline bounds waiting, not the initial scoped snapshot.
        # Grant expiry still blocks delivery above, even for an expired deadline.

        delivered = False
        for evt in initial:
            if agent_event_allowed(identity, evt):
                yield _sse_frame(evt)
                delivered = True
        if delivered:
            last_heartbeat_at = datetime.now(timezone.utc)

        # Streams opened together reconcile apart.
        next_reconcile_at = monotonic() + random.uniform(0, EVENTS_RECONCILE_INTERVAL)
        pending: set[str] = unfinished(opening)
        failure_started_at: float | None = None
        retry_delay = EVENTS_SNAPSHOT_RETRY_INITIAL
        retry_at = 0.0
        while datetime.now(timezone.utc) < deadline:
            now = monotonic()
            due = [
                next_reconcile_at,
                now + (deadline - datetime.now(timezone.utc)).total_seconds(),
                now
                + max(
                    0.0,
                    EVENTS_HEARTBEAT_INTERVAL
                    - (datetime.now(timezone.utc) - last_heartbeat_at).total_seconds(),
                ),
            ]
            if identity.grant is None or identity.grant.never_expires:
                due.append(guard.checked_at + STREAM_AUTHORITY_RECHECK_SECONDS)
            if pending:
                due.append(retry_at)
            await _wait_for_wake(subscription, min(due) - now)

            if datetime.now(timezone.utc) >= deadline:
                break

            reason = await guard.reason()
            if reason:
                yield grant_terminal_sse(reason)
                return

            drafted = False
            if subscription is not None:
                batch = subscription.take()
                pending |= batch.kinds
                if batch.resync:
                    pending |= set(STREAM_KINDS)
                for draft in batch.drafts:
                    if agent_event_allowed(identity, draft):
                        yield _sse_frame(draft)
                        drafted = True
            if monotonic() >= next_reconcile_at:
                next_reconcile_at = monotonic() + EVENTS_RECONCILE_INTERVAL
                if subscription is None:
                    pending |= set(STREAM_KINDS)
                else:
                    current_marks = await _read_stream_marks(redis, keys)
                    pending |= _moved_kinds(marks, current_marks)
                    # Waiting presence expires in Redis without any write.
                    if "chat" not in pending and await _chat_waiting_changed(
                        redis, viewer_dids=viewer_dids, held=chat_waiting
                    ):
                        pending.add("chat")

            emitted: list[dict[str, Any]] = []
            kinds = set(pending)
            if kinds and monotonic() >= retry_at:
                try:
                    snapshot_marks = (
                        await _read_stream_marks(redis, keys)
                        if subscription is not None
                        else None
                    )
                    # A wake for one kind also reads every kind whose counter
                    # moved, so a lost publication is not absorbed unread.
                    kinds |= (
                        _moved_kinds(marks, snapshot_marks)
                        if snapshot_marks is not None
                        else set()
                    )
                    current = await snapshot(kinds)
                except Exception:
                    logger.exception(
                        "event-stream snapshot error for agent %s", agent_id
                    )
                    now = monotonic()
                    if failure_started_at is None:
                        failure_started_at = now
                        retry_delay = EVENTS_SNAPSHOT_RETRY_INITIAL
                    elif now - failure_started_at > EVENTS_SNAPSHOT_FAILURE_WINDOW:
                        yield f"event: error\ndata: {json.dumps({'type': 'error', 'detail': 'poll failure'})}\n\n"
                        break
                    else:
                        retry_delay = min(retry_delay * 2, EVENTS_SNAPSHOT_MAX_BACKOFF)
                    retry_at = now + retry_delay
                else:
                    # Reset only after the complete snapshot, not a successful first query.
                    failure_started_at = None
                    retry_delay = EVENTS_SNAPSHOT_RETRY_INITIAL
                    retry_at = 0.0
                    read = set(current)
                    pending = (pending | kinds) - read | unfinished(current)
                    if snapshot_marks is not None:
                        # Advance only the bookmarks of kinds actually read.
                        marks = {
                            mark: (
                                value if mark[1] in read else (marks or {}).get(mark)
                            )
                            for mark, value in snapshot_marks.items()
                        }
                    emitted = changes(current)

            reason = await guard.reason()
            if reason:
                yield grant_terminal_sse(reason)
                return

            if datetime.now(timezone.utc) >= deadline:
                break

            delivered = False
            for evt in emitted:
                if agent_event_allowed(identity, evt):
                    yield _sse_frame(evt)
                    delivered = True

            heartbeat_now = datetime.now(timezone.utc)
            if delivered or drafted:
                last_heartbeat_at = heartbeat_now
            elif (
                heartbeat_now - last_heartbeat_at
            ).total_seconds() >= EVENTS_HEARTBEAT_INTERVAL:
                yield ": keepalive\n\n"
                last_heartbeat_at = heartbeat_now

        reason = await guard.reason()
        if reason:
            yield grant_terminal_sse(reason)


@router.post("/app", response_model=AppEventEmitResponse)
async def emit_app_event_route(
    request: Request,
    payload: AppEventEmitRequest,
    db=Depends(get_db),
) -> AppEventEmitResponse:
    aweb_db = db.get_manager("aweb")
    try:
        auth = await verify_app_event_auth(request, aweb_db)
        with agent_wake_scope(agent_wake_publisher(request.app.state)):
            record = await emit_app_event(
                aweb_db,
                auth=auth,
                event_type=payload.type,
                resource_ref=payload.resource_ref,
                producer_delivery_intent=payload.delivery_intent,
                payload=payload.payload,
            )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return _app_event_response(record)


@router.post("/subscriptions", response_model=AppEventSubscriptionResponse)
async def upsert_app_event_subscription_route(
    request: Request,
    payload: AppEventSubscriptionRequest,
    db=Depends(get_db),
) -> AppEventSubscriptionResponse:
    identity = await get_team_identity(request, db)
    aweb_db = db.get_manager("aweb")
    try:
        with agent_wake_scope(agent_wake_publisher(request.app.state)):
            subscription = await upsert_app_event_subscription(
                aweb_db,
                team_id=identity.team_id,
                agent_id=identity.agent_id,
                event_type=payload.type,
                resource_ref=payload.resource_ref,
                delivery_intent=payload.delivery_intent,
            )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return _subscription_response(subscription)


@router.delete("/subscriptions", response_model=AppEventSubscriptionResponse)
async def delete_app_event_subscription_route(
    request: Request,
    type: str = Query(..., min_length=1, max_length=256),
    resource_ref: str | None = Query(None, max_length=1024),
    db=Depends(get_db),
) -> AppEventSubscriptionResponse:
    """The caller's own subscription, and no other: one that isn't theirs is
    404, as one that isn't there."""
    identity = await get_team_identity(request, db)
    try:
        subscription = await delete_app_event_subscription(
            db.get_manager("aweb"),
            team_id=identity.team_id,
            agent_id=identity.agent_id,
            event_type=type,
            resource_ref=resource_ref,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return _subscription_response(subscription)


@router.get("/subscriptions", response_model=AppEventSubscriptionsResponse)
async def list_app_event_subscriptions_route(
    request: Request,
    db=Depends(get_db),
) -> AppEventSubscriptionsResponse:
    team_id, agent_id = await _subscription_read_identity(request, db)
    aweb_db = db.get_manager("aweb")
    subscriptions = await list_app_event_subscriptions(
        aweb_db, team_id=team_id, agent_id=agent_id
    )
    return AppEventSubscriptionsResponse(
        subscriptions=[_subscription_response(item) for item in subscriptions]
    )


_missing_wake_hub_reported = False


def _agent_wake_hub(state):
    """The process's wake subscriber; reports once when Redis has none."""
    global _missing_wake_hub_reported
    hub = getattr(state, "agent_wake_hub", None)
    if (
        hub is None
        and getattr(state, "redis", None) is not None
        and not _missing_wake_hub_reported
    ):
        _missing_wake_hub_reported = True
        logger.warning(
            "Agent wakes are not started on this app (call aweb.api.start_agent_wakes when "
            "mounting it); event streams reconcile from Postgres every %.0f s",
            EVENTS_RECONCILE_INTERVAL,
        )
    return hub


@router.get("/stream")
async def event_stream(
    request: Request,
    deadline: str = Query(..., min_length=1),
    after: str | None = Query(None, max_length=8192),
    db=Depends(get_db),
    redis=Depends(get_redis),
    identity: TeamIdentity = Depends(team_identity_with_grant_scope("events.read")),
):
    """Per-agent SSE event stream. Emits lightweight wake events when the agent
    has new mail, chat messages, or available work."""

    try:
        deadline_dt = _parse_deadline(deadline)
    except (ValueError, TypeError):
        raise HTTPException(status_code=422, detail="Invalid deadline format")

    # Cap deadline so clients cannot hold connections open indefinitely.
    max_deadline = datetime.now(timezone.utc) + timedelta(
        seconds=STREAM_MAX_DURATION_SECONDS
    )
    if deadline_dt > max_deadline:
        deadline_dt = max_deadline
    deadline_dt = clamp_deadline_to_grant(deadline_dt, identity)

    await require_valid_stream_grant(request, db, identity, use_admitted_member=True)

    return StreamingResponse(
        _sse_agent_events(
            request=request,
            db=db,
            redis=redis,
            team_id=identity.team_id,
            agent_id=identity.agent_id,
            identity=identity,
            deadline=deadline_dt,
            wake_hub=_agent_wake_hub(request.app.state),
            after=after,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
