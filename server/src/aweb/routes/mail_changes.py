"""Participant-only passive hints. Existing signed message reads remain authoritative."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import aclosing
from datetime import datetime, timezone
import json
from uuid import UUID

from awid.registry import RegistryError
from awid.team_certificate import TeamCertificateError, verify_team_certificate_claims
from awid.team_ids import parse_team_id
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.responses import StreamingResponse
from starlette.types import Message, Send

from aweb.agent_wake import did_wake_key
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
    MailChangeReadBudget,
)
from aweb.recipient_changes import (
    decode_change_cursor,
    encode_change_cursor,
    read_change_heads,
    read_recipient_changes,
)
from aweb.team_auth_deps import get_team_identity

router = APIRouter()
_HEARTBEAT_SECONDS = 15
_RETRY = {"Retry-After": "5"}
_REFUSED = "A current standing team person is required"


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
    identity: TeamIdentity = Depends(get_team_identity),
):
    kind = getattr(request.state, "identity_kind", None)
    standing = getattr(request.state, "member_standing", None)
    # The team-certificate check in force admitted this request: the standing
    # statement after the cutover, the per-request check before it
    # (docs/team-auth-envelope-v2.md). The mode is recorded for the stream.
    by_standing = require_member_standing()
    if (
        (by_standing and standing is None)
        or identity.grant is not None
        or not has_verified_team_certificate(identity)
        or not identity.did_aw
        or not identity.certificate_id
        or kind is None
        or not kind.is_human
        or kind.did_aw != identity.did_aw
        or kind.did_key != identity.did_key
    ):
        raise HTTPException(403, _REFUSED)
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
    state = native_application_state(request.app.state)
    authority = getattr(state, "mail_change_authority", None)
    hub = getattr(state, "agent_wake_hub", None)
    if authority is None or hub is None:
        raise HTTPException(503, "Mail change listener unavailable", headers=_RETRY)
    if by_standing:
        _, admitted = standing
        issuer = admitted.team.statement.issuer
        certificate = admitted.certificate
    else:
        issuer, certificate = await _certificate_before_cutover(
            request, identity, domain
        )
    if not issuer or certificate.team_did_key != identity.verified_team_did_key:
        raise HTTPException(403, _REFUSED)
    expires = elapsed() + duration
    stream = _changes(
        request,
        db,
        hub,
        authority,
        identity,
        actor_id,
        domain,
        team,
        issuer,
        certificate.fingerprint,
        by_standing,
        expires,
        after,
    )
    return _MailChangeResponse(stream, expires)


async def _certificate_before_cutover(request, identity, domain):
    """Before the cutover, what the standing statement supplies after it.

    The registry is the one this server selects for the team's domain, never
    a value from the request. The certificate is the one this request was
    admitted with, checked again here for its hash.
    """
    try:
        certificate = verify_team_certificate_claims(
            request.headers.get("X-AWID-Team-Certificate") or "",
            subject_did_key=identity.did_key,
            team_did_key=identity.verified_team_did_key or "",
        )
    except TeamCertificateError:
        raise HTTPException(403, _REFUSED) from None
    if certificate.claims["certificate_id"] != identity.certificate_id:
        raise HTTPException(403, _REFUSED)
    try:
        registry = application_registry_client(request.app.state)
        issuer = await registry.registry_url_for_domain(domain)
    except (RegistryError, RegistryClientUnavailable):
        raise HTTPException(
            503, "Mail change listener unavailable", headers=_RETRY
        ) from None
    return issuer, certificate


async def _bounded_changes(stream, deadline: float):
    async with aclosing(stream):
        while (remaining := deadline - elapsed()) > 0:
            try:
                async with asyncio.timeout(remaining):
                    frame = await anext(stream)
            except (StopAsyncIteration, TimeoutError):
                return
            yield frame


async def _fresh_status(
    request, authority, identity, domain, team, issuer, fingerprint
):
    try:
        registry = application_registry_client(request.app.state)
        key = (
            issuer,
            identity.team_id,
            identity.verified_team_did_key,
            identity.certificate_id,
            fingerprint,
        )

        async def read():
            return await registry.get_team_certificate_status_fresh(
                domain,
                team,
                identity.certificate_id,
                registry_url=issuer,
                budgeted=True,
            )

        acquired_at, status = await authority.observe(key, read)
    except (RegistryError, RegistryClientUnavailable, TimeoutError):
        return None, "verification_unavailable"
    if (
        status is None
        or status["status"] != "active"
        or status["team_did_key"] != identity.verified_team_did_key
    ):
        return None, "team_membership_not_current"
    return acquired_at, None


async def _local_reason(request, db, identity, by_standing):
    # A cutover change in either direction ends the stream: it does not go on
    # under the other mode's evidence.
    if require_member_standing() is not by_standing:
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


def _recent(acquired_at: float) -> bool:
    return 0 <= elapsed() - acquired_at < STATUS_MAX_AGE_SECONDS


def _frame(name: str, payload: dict) -> str:
    return f"event: {name}\ndata: {json.dumps(payload)}\n\n"


async def _changes(
    request,
    db,
    hub,
    authority: MailChangeReadBudget,
    identity: TeamIdentity,
    actor_id: UUID,
    domain: str,
    team: str,
    issuer: str,
    fingerprint: str,
    by_standing: bool,
    ends_at: float,
    after: str,
):
    key = did_wake_key(identity.did_aw)
    manager = db.get_manager("aweb")
    positions = decode_change_cursor(after, [key])

    async def authorized_hint(message_id=None):
        began, reason = await _fresh_status(
            request, authority, identity, domain, team, issuer, fingerprint
        )
        if reason:
            return None, reason
        conversation = None
        if message_id is not None:
            conversation = await _attributed_conversation(
                db, identity, actor_id, message_id
            )
        reason = await _local_reason(request, db, identity, by_standing)
        if reason:
            return None, reason
        if not _recent(began):
            return None, "verification_unavailable"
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
                reason = await _local_reason(request, db, identity, by_standing)
                if reason:
                    yield grant_terminal_sse(reason)
                    return
                if elapsed() < ends_at:
                    yield ": keepalive\n\n"
            subscription.take()
