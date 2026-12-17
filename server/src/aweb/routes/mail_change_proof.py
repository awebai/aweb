"""Opt-in private mail change hints for the disposable native sync proof."""

from __future__ import annotations

import asyncio
import json
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from uuid import UUID

from asyncpg import InterfaceError
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.responses import StreamingResponse

from aweb.application_state import (
    RegistryClientUnavailable,
    application_registry_client,
)
from aweb.auth_context import TeamIdentity, has_verified_team_certificate
from aweb.certificate_evidence import EvidenceMode
from aweb.deps import get_db
from aweb.grant_streams import (
    STREAM_MAX_DURATION_SECONDS,
    grant_terminal_reason,
    grant_terminal_sse,
    require_valid_stream_grant,
)
from aweb.messaging.mail_change_proof import attributed_people, channel_name, enabled
from aweb.team_auth_deps import get_team_identity
from aweb.team_registry import revoked_certificates

router = APIRouter()
_HEARTBEAT_SECONDS = 15
_QUEUE_SIZE = 128


@router.get("/changes")
async def mail_changes(
    request: Request,
    deadline: str = Query(..., min_length=1),
    db=Depends(get_db),
    identity: TeamIdentity = Depends(get_team_identity),
):
    if not enabled():
        raise HTTPException(404, "Not found")
    kind = getattr(request.state, "identity_kind", None)
    if (
        identity.grant is not None
        or not has_verified_team_certificate(identity)
        or not identity.did_aw
        or kind is None
        or not kind.is_human
        or kind.did_aw != identity.did_aw
        or kind.did_key != identity.did_key
    ):
        raise HTTPException(403, "A signed-in team person is required")
    try:
        ends_at = datetime.fromisoformat(deadline)
        if ends_at.tzinfo is None:
            raise ValueError("deadline needs a timezone")
    except ValueError:
        raise HTTPException(422, "Invalid deadline format") from None
    ends_at = min(
        ends_at,
        datetime.now(timezone.utc) + timedelta(seconds=STREAM_MAX_DURATION_SECONDS),
    )
    await require_valid_stream_grant(request, db, identity, use_admitted_member=True)
    return StreamingResponse(
        _changes(request, db, identity, ends_at),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _terminal_reason(request: Request, db, identity: TeamIdentity):
    # The open stream may still hold an admitted feed snapshot after AWID has
    # acknowledged withdrawal. Use the existing fresh exact-certificate read.
    try:
        registry = application_registry_client(request.app.state)
        revoked = await revoked_certificates(
            registry,
            identity.team_id,
            certificate_ids=[identity.certificate_id],
            evidence=EvidenceMode.FRESH,
        )
        if identity.certificate_id in revoked:
            return "team_membership_not_current"
        return await grant_terminal_reason(request, db, identity)
    except (RegistryClientUnavailable, HTTPException):
        return "verification_unavailable"


async def _changes(request: Request, db, identity: TeamIdentity, ends_at: datetime):
    aweb_db = db.get_manager("aweb")
    channel = channel_name(identity.team_id, identity.did_aw)
    pending: asyncio.Queue[UUID | None] = asyncio.Queue(_QUEUE_SIZE)
    reconnect = False

    def received(_connection, _pid, _channel, payload):
        nonlocal reconnect
        try:
            message_id = UUID(payload)
        except ValueError:
            return
        try:
            pending.put_nowait(message_id)
        except asyncio.QueueFull:
            # End the stream so the client reconciles a lost hint by reading history.
            reconnect = True

    def lost(_connection):
        nonlocal reconnect
        reconnect = True
        if pending.empty():
            pending.put_nowait(None)

    # A direct listener per subscriber is sufficient for the disposable proof.
    # A serving implementation needs a bounded shared listener and a session pool.
    async with aweb_db.acquire() as listener:
        listener.add_termination_listener(lost)
        await listener.add_listener(channel, received)
        try:
            reason = await _terminal_reason(request, db, identity)
            if reason:
                yield grant_terminal_sse(reason)
                return
            if reconnect or datetime.now(timezone.utc) >= ends_at:
                return
            yield "event: ready\ndata: {}\n\n"
            while not reconnect:
                remaining = (ends_at - datetime.now(timezone.utc)).total_seconds()
                if remaining <= 0:
                    return
                try:
                    message_id = await asyncio.wait_for(
                        pending.get(), timeout=min(_HEARTBEAT_SECONDS, remaining)
                    )
                except TimeoutError:
                    message_id = None
                if reconnect or datetime.now(timezone.utc) >= ends_at:
                    return
                conversation_id = None
                if message_id is not None:
                    rows = await attributed_people(
                        aweb_db,
                        message_id,
                        team_id=identity.team_id,
                        did_aw=identity.did_aw,
                        agent_id=UUID(identity.agent_id),
                    )
                    if len(rows) == 1:
                        conversation_id = rows[0]["conversation_id"]
                if conversation_id is None and message_id is not None:
                    continue
                reason = await _terminal_reason(request, db, identity)
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                if reconnect or datetime.now(timezone.utc) >= ends_at:
                    return
                if conversation_id is None:
                    yield ": keepalive\n\n"
                else:
                    payload = json.dumps(
                        {
                            "message_id": str(message_id),
                            "conversation_id": str(conversation_id),
                        }
                    )
                    yield f"event: mail_change\ndata: {payload}\n\n"
        finally:
            with suppress(InterfaceError):
                listener.remove_termination_listener(lost)
                await listener.remove_listener(channel, received)
