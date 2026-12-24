"""Participant-only passive hints. Existing signed message reads remain authoritative."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import aclosing
from datetime import datetime, timezone
from enum import StrEnum
import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.responses import StreamingResponse
from starlette.types import Message, Send

from aweb.agent_wake import did_wake_key
from aweb.application_state import (
    RegistryClientUnavailable,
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
from aweb.recipient_changes import (
    decode_change_cursor,
    encode_change_cursor,
    read_change_heads,
    read_recipient_changes,
)
from aweb.team_auth_deps import team_identity_with_grant_scope

router = APIRouter()
_HEARTBEAT_SECONDS = 15
_RETRY = {"Retry-After": "5"}
_REFUSED = "A current standing team person is required"
# The person's own certificate, or a grant of theirs that reads mail.
_person_or_mail_grant = team_identity_with_grant_scope("mail.read")


class _Admission(StrEnum):
    """What admitted a stream, and so what it is checked against while it is
    open (docs/mail-and-chat.md, "Passive participant mail changes")."""

    # The person's certificate, by the per-request check: before the cutover.
    CERTIFICATE = "certificate"
    # The person's certificate, by its standing statement: after the cutover.
    STANDING = "standing"
    # A grant of the person that reads mail, in either mode.
    GRANT = "grant"


def _certificate_admission() -> _Admission:
    """The certificate check in force now (docs/team-auth-envelope-v2.md)."""
    return _Admission.STANDING if require_member_standing() else _Admission.CERTIFICATE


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
    after: str = Query("", max_length=8192),
    db=Depends(get_db),
    identity: TeamIdentity = Depends(_person_or_mail_grant),
):
    kind = getattr(request.state, "identity_kind", None)
    standing = getattr(request.state, "member_standing", None)
    # A person's grant with mail.read already reads every mail a hint points
    # at, and the stream ends with the grant (docs/identity.md, "A grant held
    # by a service"). Otherwise the person's own certificate opens it, by the
    # check in force; the admission is recorded for the stream.
    admission = (
        _Admission.GRANT if identity.grant is not None else _certificate_admission()
    )
    person = (
        bool(identity.did_aw)
        and kind is not None
        and kind.is_human
        and kind.did_aw == identity.did_aw
        and kind.did_key == identity.did_key
    )
    certified = (
        has_verified_team_certificate(identity)
        and bool(identity.certificate_id)
        and not (admission is _Admission.STANDING and standing is None)
    )
    if not person or not (admission is _Admission.GRANT or certified):
        raise HTTPException(403, _REFUSED)
    try:
        ends_at = datetime.fromisoformat(deadline)
        if ends_at.tzinfo is None:
            raise ValueError("deadline needs a timezone")
        actor_id = UUID(identity.agent_id)
    except ValueError:
        raise HTTPException(422, "Invalid mail change subscription") from None
    duration = min(
        STREAM_MAX_DURATION_SECONDS,
        (ends_at - datetime.now(timezone.utc)).total_seconds(),
    )
    hub = getattr(native_application_state(request.app.state), "agent_wake_hub", None)
    if hub is None:
        raise HTTPException(503, "Mail change listener unavailable", headers=_RETRY)
    if admission is _Admission.STANDING:
        _, admitted = standing
        if admitted.certificate.team_did_key != identity.verified_team_did_key:
            raise HTTPException(403, _REFUSED)
    expires = elapsed() + duration
    stream = _changes(
        request,
        db,
        hub,
        identity,
        actor_id,
        admission,
        expires,
        after,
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


async def _local_reason(request, db, identity, admission: _Admission):
    """Why the stream ends now, or None: the membership rule of a signed request.

    Before the cutover that is the team's cached revocation list, as fresh as
    any signed request has it; after it, the admitted standing statement
    against the applied feed (docs/mail-and-chat.md, "Passive participant mail
    changes"). Neither makes a registry read of its own for a hint.
    """
    # A cutover change in either direction ends a certificate's stream: it does
    # not go on under the other mode's evidence. A grant's stream has neither
    # mode's evidence and ends with the grant alone.
    if admission is not _Admission.GRANT and admission is not _certificate_admission():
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
              -- An alias or ID route stores no recipient actor; the row is
              -- still signed to this person's stable ID, in a team where a
              -- is their actor (messaging/mail_storage.py, _person_actor).
              OR (m.to_agent_id IS NULL AND m.to_did = $4)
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


def _frame(name: str, payload: dict) -> str:
    return f"event: {name}\ndata: {json.dumps(payload)}\n\n"


async def _changes(
    request,
    db,
    hub,
    identity: TeamIdentity,
    actor_id: UUID,
    admission: _Admission,
    ends_at: float,
    after: str,
):
    key = did_wake_key(identity.did_aw)
    manager = db.get_manager("aweb")
    positions = decode_change_cursor(after, [key])

    async def authorized_hint(message_id=None):
        conversation = None
        if message_id is not None:
            conversation = await _attributed_conversation(
                db, identity, actor_id, message_id
            )
        reason = await _local_reason(request, db, identity, admission)
        if reason:
            return None, reason
        return conversation, None

    async with hub.subscribe([key], sequenced=True) as subscription:
        _, reason = await authorized_hint()
        if reason:
            yield grant_terminal_sse(reason)
            return
        if elapsed() >= ends_at:
            return
        yield _frame("ready", {})
        if positions is None:
            positions = await read_change_heads(manager, [key])
            yield _frame("reset", {"cursor": encode_change_cursor(positions)})
        reported = None
        while elapsed() < ends_at:
            page = await read_recipient_changes(manager, positions)
            if page.reset:
                _, reason = await authorized_hint()
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                positions = page.heads
                reported = None
                yield _frame("reset", {"cursor": encode_change_cursor(positions)})
                continue
            for change in page.changes:
                if elapsed() >= ends_at:
                    return
                if (
                    change.kind == "passive_mail"
                    and change.team_id == identity.team_id
                    and change.actor_id == actor_id
                ):
                    # The indexed sequence is delivery state, not authority.
                    # Recheck the original signed local actor and membership.
                    conversation, reason = await authorized_hint(change.item_id)
                    if reason:
                        yield grant_terminal_sse(reason)
                        return
                    if (
                        conversation is not None
                        and conversation == change.conversation_id
                    ):
                        positions[key] = change.seq
                        yield _frame(
                            "mail_change",
                            {
                                "message_id": str(change.item_id),
                                "conversation_id": str(conversation),
                                "recipient_key": key,
                                "seq": change.seq,
                                "cursor": encode_change_cursor(positions),
                            },
                        )
                        continue
                positions[key] = change.seq
            if positions[key] < page.heads[key]:
                continue
            cursor = encode_change_cursor(positions)
            if cursor != reported:
                yield _frame("cursor", {"cursor": cursor})
                reported = cursor
            remaining = ends_at - elapsed()
            if remaining <= 0:
                return
            try:
                await asyncio.wait_for(
                    subscription.wait(), min(_HEARTBEAT_SECONDS, remaining)
                )
            except TimeoutError:
                reason = await _local_reason(request, db, identity, admission)
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                if elapsed() < ends_at:
                    yield ": keepalive\n\n"
            subscription.take()
