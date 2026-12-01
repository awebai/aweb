"""Per-recipient room notices, independent of mail/chat delivery state."""

from __future__ import annotations

from aweb.member_team_key import current_member_sql

import logging
from time import monotonic
from uuid import UUID

from fastapi import HTTPException, Request
from aweb.grant_streams import (
    grant_has_scope,
    grant_terminal_reason,
    require_valid_stream_grant,
    standing_stream_terminal_reason,
)
from aweb.identity_binding import verify_identity_binding
from aweb.id_chain_auth import authenticate_id_chain
from aweb.messaging.room import _active_member, _post_dict, _uuid
from aweb.team_auth_deps import recheck_request_standing
from aweb.service_errors import ServiceError
from aweb.auth_context import TeamIdentity, has_verified_team_certificate
from aweb.team_registry import native_database_manager, resolve_team_key
from aweb.config import require_member_standing

logger = logging.getLogger(__name__)

ROOM_AUTHORITY_MAX_AGE_SECONDS = 60.0


class RoomAuthorityUnavailable(Exception):
    """Current room authority could not be established right now; retry later."""


class RoomAuthorityWindow:
    """Room authority proved for one stream and trusted for 60 s.

    A stream emits room content only while its last successful authority
    check is younger than the bound; a failed check trusts nothing.
    """

    def __init__(self) -> None:
        self._checked_at: float | None = None

    def fresh(self) -> bool:
        return (
            self._checked_at is not None
            and monotonic() - self._checked_at < ROOM_AUTHORITY_MAX_AGE_SECONDS
        )

    async def ensure(self, request, db, identity) -> None:
        """Refresh authority unless fresh; raises when current membership refuses.

        At the standing cutover the member's standing is re-decided on every
        call against the applied feed, even while the room's own authority
        is within its 60 s window.
        """
        await _require_room_standing(request, db, identity)
        if self.fresh():
            return
        self._checked_at = None
        started_at = monotonic()
        await _refresh_room_authority(request, db, identity)
        self._checked_at = started_at


async def room_delivery_standing_reason(request, db, identity) -> str | None:
    """The standing decision for delivering a newly selected room batch.

    At the cutover the stream's opening receipt is re-decided against the
    applied feed before room content is emitted, independently of the
    room's own 60 s authority window. A reason ends the stream; the member
    renews and reconnects.
    """
    try:
        await _require_room_standing(request, db, identity)
    except HTTPException as exc:
        return str(exc.detail)
    return None


async def _require_room_standing(request, db, identity) -> None:
    if not (
        require_member_standing()
        and identity.grant is None
        and has_verified_team_certificate(identity)
    ):
        return
    reason = await standing_stream_terminal_reason(
        request, native_database_manager(db), agent_id=UUID(identity.agent_id)
    )
    if reason:
        raise HTTPException(status_code=403, detail=reason)


async def _refresh_room_authority(request, db, identity):
    # A snapshot is not a new HTTP request. Its opening signature/timestamp
    # already admitted this actor; only current authority must be refreshed.
    # Reset request-local binding observations so they cannot outlive the
    # production registry cache bounds during the stream.
    # The opening standing receipt stays: it is this stream's membership proof.
    opening = getattr(request.state, "member_standing", None)
    authority_request = Request(
        {
            **request.scope,
            "state": {} if opening is None else {"member_standing": opening},
        }
    )
    if identity.grant is not None:
        reason = await grant_terminal_reason(authority_request, db, identity)
        if reason:
            raise HTTPException(status_code=403, detail=reason)
        row = await db.get_manager("aweb").fetch_one(
            """SELECT team_id, scopes FROM {{tables.identity_session_grants}}
            WHERE grant_id=$1 AND subject_agent_id=$2""",
            UUID(identity.grant.grant_id),
            UUID(identity.agent_id),
        )
        if (
            not row
            or row["team_id"] != identity.team_id
            or "chat.read" not in (row["scopes"] or ())
        ):
            raise HTTPException(status_code=403, detail="Room grant out of scope")
    elif has_verified_team_certificate(identity):
        # Keep the room's direct refresh of the admitted team key, except at
        # the standing cutover, where the live-connect row holds the key. The
        # shared stream owner then checks the opening credential and the row.
        if not require_member_standing():
            team_key = await resolve_team_key(authority_request, identity.team_id)
            if not team_key:
                raise HTTPException(status_code=401, detail="unknown_team")
        await require_valid_stream_grant(authority_request, db, identity)
    else:
        raise HTTPException(
            status_code=403, detail="Room stream requires native membership authority"
        )
    binding = await verify_identity_binding(
        authority_request,
        did_key=identity.did_key,
        did_aw=identity.did_aw,
        address=identity.address,
    )
    await authenticate_id_chain(authority_request, binding)


async def count_room_notices(db, actor: TeamIdentity) -> int:
    """Count for an already room-admitted actor; no content, locks or receipts.

    Callers establish current room membership through ordinary admission.
    This SELECT also binds the live member/key/team and any admitted grant,
    so a stale actor or narrowed grant cannot disclose another count.
    """
    if not grant_has_scope(actor, "chat.read"):
        return 0
    grant = actor.grant
    return int(
        await native_database_manager(db).fetch_val(
            """
        SELECT count(*)
        FROM {{tables.room_post_notices}} n
        JOIN {{tables.room_messages}} m ON m.message_id=n.message_id
        JOIN {{tables.team_rooms}} r ON r.room_id=m.room_id
        JOIN {{tables.agents}} a ON a.agent_id=n.recipient_agent_id
          AND a.team_id=r.team_id
        WHERE a.agent_id=$1 AND a.team_id=$2 AND a.did_key=$3
          AND """
            + current_member_sql("a")
            + """
          AND ($4::uuid IS NULL OR EXISTS (
              SELECT 1 FROM {{tables.identity_session_grants}} g
              WHERE g.grant_id=$4 AND g.subject_agent_id=a.agent_id
                AND g.team_id=a.team_id AND g.grant_did_key=$5
                AND g.revoked_at IS NULL AND 'chat.read'=ANY(g.scopes)
                AND (g.expires_at>now() OR g.expires_at>=g.issued_at+interval '99 years')
          ))
        """,
            UUID(actor.agent_id),
            actor.team_id,
            actor.did_key,
            UUID(grant.grant_id) if grant else None,
            grant.session_did_key if grant else None,
        )
    )


async def pending_room_notices(db, actor, *, limit=50):
    async with db.get_manager("aweb").transaction() as tx:
        await _active_member(tx, actor)
        rows = await tx.fetch_all(
            """
            SELECT m.*
            FROM {{tables.room_post_notices}} n
            JOIN {{tables.room_messages}} m ON m.message_id=n.message_id
            JOIN {{tables.team_rooms}} r ON r.room_id=m.room_id
            WHERE n.recipient_agent_id=$1 AND r.team_id=$2
            ORDER BY m.sequence LIMIT $3
        """,
            UUID(actor.agent_id),
            actor.team_id,
            limit,
        )
        notices = []
        for row in rows:
            post = _post_dict(row, actor.team_id)
            notices.append(
                {
                    "type": "actionable_room_post",
                    "team_id": actor.team_id,
                    "agent_id": str(actor.agent_id),
                    "room_id": post["room_id"],
                    "message_id": post["message_id"],
                    "from_alias": post["from_alias"],
                    "from_did": post["from_did"],
                    "from_stable_id": post["from_stable_id"],
                    "subject": post["subject"],
                }
            )
        count = await count_room_notices(tx, actor)
        return {
            "pending_count": count,
            "notices": notices,
            "has_more": count > len(notices),
        }


async def ack_room_notice(db, actor, message_id, *, request):
    """Clear the actor's notice for a room post.

    ``request`` carries an ordinary member's standing receipt, re-decided
    after the member lock and the DELETE, before commit.
    """
    message_id = _uuid(message_id)
    async with db.get_manager("aweb").transaction() as tx:
        await _active_member(tx, actor)
        await tx.execute(
            """DELETE FROM {{tables.room_post_notices}} n
            USING {{tables.room_messages}} m, {{tables.team_rooms}} r
            WHERE n.message_id=$1 AND n.recipient_agent_id=$2
              AND m.message_id=n.message_id AND r.room_id=m.room_id AND r.team_id=$3
        """,
            message_id,
            UUID(actor.agent_id),
            actor.team_id,
        )
        await recheck_request_standing(request, tx, agent_id=UUID(actor.agent_id))
    return {"message_id": str(message_id), "status": "acknowledged"}


async def current_room_events(
    request, db, identity, authority: RoomAuthorityWindow | None = None
):
    """Pending room notices, after current membership authority admits them.

    With ``authority`` the check is reused while younger than 60 s, and an
    unavailable authority raises ``RoomAuthorityUnavailable`` so the stream
    can retry; without it every call re-proves authority and any failure
    shows nothing.
    """
    if not grant_has_scope(identity, "chat.read"):
        return []
    # No room activity adds no authority call to an existing mail/chat stream.
    exists = await db.get_manager("aweb").fetch_val(
        """
        SELECT EXISTS (SELECT 1 FROM {{tables.room_post_notices}}
        WHERE recipient_agent_id=$1)
    """,
        UUID(identity.agent_id),
    )
    if not exists:
        return []
    try:
        if authority is None:
            await _refresh_room_authority(request, db, identity)
        else:
            await authority.ensure(request, db, identity)
        return (await pending_room_notices(db, identity))["notices"]
    except (HTTPException, ServiceError) as exc:
        if authority is not None and getattr(exc, "status_code", 500) >= 500:
            # A dependency outage is not a refusal: nothing is shown now and
            # the caller retries the same notices once authority answers.
            raise RoomAuthorityUnavailable(str(getattr(exc, "detail", exc))) from exc
        logger.warning(
            "Room notice snapshot refused by current membership authority",
            exc_info=True,
        )
        return []
