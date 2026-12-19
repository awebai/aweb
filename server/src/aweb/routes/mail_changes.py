"""Participant-only passive hints. Existing signed message reads remain authoritative."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import aclosing
from datetime import datetime, timezone
import json
from uuid import UUID

from awid.registry import RegistryError
from awid.team_ids import parse_team_id
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.responses import StreamingResponse
from starlette.types import Message, Send

from aweb.application_state import (
    RegistryClientUnavailable,
    application_registry_client,
    native_application_state,
)
from aweb.auth_context import TeamIdentity, has_verified_team_certificate
from aweb.config import require_member_standing
from aweb.deps import get_db
from aweb.grant_streams import (
    STREAM_MAX_DURATION_SECONDS,
    grant_terminal_reason,
    grant_terminal_sse,
)
from aweb.human_kind import human_predicate_sql
from aweb.identity_binding import IdentityProjectionField, verified_identity_field_sql
from aweb.live_authority import elapsed
from aweb.messaging.mail_changes import (
    STATUS_MAX_AGE_SECONDS,
    MailChangeHub,
    mail_change_scope,
)
from aweb.team_auth_deps import get_team_identity

router = APIRouter()
_HEARTBEAT_SECONDS = 15
_RETRY = {"Retry-After": "5"}


class _MailChangeDeadlineReached(Exception):
    pass


class _MailChangeResponse(StreamingResponse):
    def __init__(self, stream: AsyncGenerator[str, None], deadline: float):
        self._stream = _bounded_changes(stream, deadline)
        self._deadline = deadline
        super().__init__(
            self._stream,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def stream_response(self, send: Send) -> None:
        async def bounded_send(message: Message) -> None:
            remaining = self._deadline - elapsed()
            if message.get("more_body") and not remaining > 0:
                raise _MailChangeDeadlineReached
            # At expiry, a writable transport can still finish with an empty EOF.
            timeout = asyncio.timeout(max(0.0, remaining))
            try:
                async with timeout:
                    await send(message)
            except TimeoutError:
                if not timeout.expired():
                    raise
                raise _MailChangeDeadlineReached from None

        # Cancellation during a write can leave the iterator suspended at a yield.
        async with aclosing(self._stream):
            try:
                await super().stream_response(bounded_send)
            except _MailChangeDeadlineReached:
                return


@router.get("/v1/messages/changes")
async def mail_changes(
    request: Request,
    deadline: str = Query(..., min_length=1),
    db=Depends(get_db),
    identity: TeamIdentity = Depends(get_team_identity),
):
    kind = getattr(request.state, "identity_kind", None)
    standing = getattr(request.state, "member_standing", None)
    if (
        not require_member_standing()
        or standing is None
        or identity.grant is not None
        or not has_verified_team_certificate(identity)
        or not identity.did_aw
        or not identity.certificate_id
        or kind is None
        or not kind.is_human
        or kind.did_aw != identity.did_aw
        or kind.did_key != identity.did_key
    ):
        raise HTTPException(403, "A current standing team person is required")
    try:
        ends_at = datetime.fromisoformat(deadline)
        if ends_at.tzinfo is None:
            raise ValueError("deadline needs a timezone")
        actor_id = UUID(identity.agent_id)
        domain, team = parse_team_id(identity.team_id)
    except ValueError:
        raise HTTPException(422, "Invalid mail change subscription") from None
    duration = min(
        STREAM_MAX_DURATION_SECONDS,
        (ends_at - datetime.now(timezone.utc)).total_seconds(),
    )
    hub = getattr(native_application_state(request.app.state), "mail_change_hub", None)
    if hub is None:
        raise HTTPException(503, "Mail change listener unavailable", headers=_RETRY)
    _, admitted = standing
    issuer = admitted.team.statement.issuer
    if (
        not issuer
        or admitted.certificate.team_did_key != identity.verified_team_did_key
    ):
        raise HTTPException(403, "A current standing team person is required")
    expires = elapsed() + duration
    stream = _changes(
        request, db, hub, identity, actor_id, domain, team, issuer, expires
    )
    return _MailChangeResponse(stream, expires)


async def _bounded_changes(stream, deadline: float):
    async with aclosing(stream):
        while (remaining := deadline - elapsed()) > 0:
            try:
                async with asyncio.timeout(remaining):
                    frame = await anext(stream)
            except (StopAsyncIteration, TimeoutError):
                return
            yield frame


async def _fresh_status(request, hub, identity, domain, team, issuer):
    try:
        registry = application_registry_client(request.app.state)
        _, admitted = request.state.member_standing
        key = (
            issuer,
            identity.team_id,
            identity.verified_team_did_key,
            identity.certificate_id,
            admitted.certificate.fingerprint,
        )

        async def read():
            return await registry.get_team_certificate_status_fresh(
                domain,
                team,
                identity.certificate_id,
                registry_url=issuer,
                budgeted=True,
            )

        acquired_at, status = await hub.authority.observe(key, read)
    except (RegistryError, RegistryClientUnavailable, TimeoutError):
        return None, "verification_unavailable"
    if (
        status is None
        or status["status"] != "active"
        or status["team_did_key"] != identity.verified_team_did_key
    ):
        return None, "team_membership_not_current"
    return acquired_at, None


async def _local_reason(request, db, identity):
    # Refuse instead of entering the legacy verify path if the setting changes.
    if not require_member_standing():
        return "team_membership_not_current"
    try:
        return await grant_terminal_reason(request, db, identity)
    except (RegistryClientUnavailable, HTTPException, TimeoutError):
        return "verification_unavailable"


async def _attributed_conversation(db, identity, actor_id, message_id):
    """Match the original local message actor and team to a current participant."""
    return await db.get_manager("aweb").fetch_value(
        f"""
        SELECT m.conversation_id
        FROM {{{{tables.messages}}}} m
        JOIN {{{{tables.agents}}}} a ON a.agent_id = $3 AND a.team_id = m.team_id
        WHERE m.message_id = $1 AND m.team_id = $2 AND a.deleted_at IS NULL
          AND {human_predicate_sql("a")}
          AND {verified_identity_field_sql(IdentityProjectionField.STABLE_DID, agent="a")} = $4
          AND (
              (m.from_agent_id = a.agent_id AND m.from_did = $4)
              OR (m.to_agent_id = a.agent_id AND m.to_did = $4)
          )
          AND EXISTS (
              SELECT 1 FROM {{{{tables.conversation_participants}}}} p
              WHERE p.conversation_id = m.conversation_id AND p.did = $4
          )
        """,
        message_id,
        identity.team_id,
        actor_id,
        identity.did_aw,
    )


def _recent(acquired_at: float) -> bool:
    return 0 <= elapsed() - acquired_at < STATUS_MAX_AGE_SECONDS


async def _changes(
    request: Request,
    db,
    hub: MailChangeHub,
    identity: TeamIdentity,
    actor_id: UUID,
    domain: str,
    team: str,
    issuer: str,
    ends_at: float,
):
    scope = mail_change_scope(identity.team_id, str(actor_id), identity.did_aw)
    with hub.subscribe(scope) as subscription:
        if subscription is None:
            yield grant_terminal_sse("verification_unavailable")
            return
        acquired_at, reason = await _fresh_status(
            request, hub, identity, domain, team, issuer
        )
        if reason is None:
            reason = await _local_reason(request, db, identity)
        if reason:
            yield grant_terminal_sse(reason)
            return
        if subscription.lost or not elapsed() < ends_at:
            return
        if not _recent(acquired_at):
            yield grant_terminal_sse("verification_unavailable")
            return
        yield "event: ready\ndata: {}\n\n"
        while not subscription.lost:
            remaining = ends_at - elapsed()
            if not remaining > 0:
                return
            try:
                message_id = await asyncio.wait_for(
                    subscription.pending.get(),
                    timeout=min(_HEARTBEAT_SECONDS, remaining),
                )
            except TimeoutError:
                message_id = None
            if subscription.lost or not elapsed() < ends_at:
                return
            if message_id is None:
                reason = await _local_reason(request, db, identity)
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                if subscription.lost or not elapsed() < ends_at:
                    return
                yield ": keepalive\n\n"
                continue

            acquired_at, reason = await _fresh_status(
                request, hub, identity, domain, team, issuer
            )
            if reason is None:
                conversation_id = await _attributed_conversation(
                    db, identity, actor_id, message_id
                )
                reason = await _local_reason(request, db, identity)
            if reason:
                yield grant_terminal_sse(reason)
                return
            if subscription.lost or not elapsed() < ends_at:
                return
            if not _recent(acquired_at):
                yield grant_terminal_sse("verification_unavailable")
                return
            if conversation_id is not None:
                data = json.dumps(
                    {
                        "message_id": str(message_id),
                        "conversation_id": str(conversation_id),
                    }
                )
                yield f"event: mail_change\ndata: {data}\n\n"
