"""Team room posts, reads and independent per-member notice receipts."""

from fastapi import APIRouter, Depends, Query, Request

from aweb.agent_wake import agent_wake_publisher, agent_wake_scope
from aweb.deps import get_db
from aweb.hooks import mutation_callback
from aweb.messaging.room import (
    ROOM_CURRENT_MEMBERSHIP_REQUIRED_DETAIL,
    RoomPost,
    room_metadata,
    read_room,
    exact_room_message,
    post_room_message,
    present_room,
)
from aweb.team_auth_deps import team_identity_with_grant_scope
from aweb.messaging.room_notices import pending_room_notices, ack_room_notice

router = APIRouter(prefix="/v1/room", tags=["room"])
_read = team_identity_with_grant_scope(
    "chat.read",
    membership_refusal_detail=ROOM_CURRENT_MEMBERSHIP_REQUIRED_DETAIL,
)
# Public host admission dependency: wraps the same authenticated identity once.
# Hosts may bind a pre-post quota check without replacing membership authority.
room_post_identity = team_identity_with_grant_scope(
    "chat.send",
    membership_refusal_detail=ROOM_CURRENT_MEMBERSHIP_REQUIRED_DETAIL,
)


@router.get("")
async def metadata(db=Depends(get_db), actor=Depends(_read)):
    return await room_metadata(db, actor)


@router.get("/notices")
async def notices(
    limit: int = Query(50, ge=1, le=200), db=Depends(get_db), actor=Depends(_read)
):
    return await pending_room_notices(db, actor, limit=limit)


@router.post("/notices/{message_id}/ack")
async def acknowledge_notice(
    request: Request, message_id: str, db=Depends(get_db), actor=Depends(_read)
):
    return await ack_room_notice(db, actor, message_id, request=request)


@router.get("/messages")
async def history(
    request: Request,
    after: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    db=Depends(get_db),
    actor=Depends(_read),
):
    return await present_room(
        db, request, await read_room(db, actor, after=after, limit=limit)
    )


@router.get("/messages/{message_id}")
async def exact(
    message_id: str, request: Request, db=Depends(get_db), actor=Depends(_read)
):
    return await present_room(
        db, request, await exact_room_message(db, actor, message_id)
    )


@router.post("/messages")
async def post(
    payload: RoomPost,
    request: Request,
    db=Depends(get_db),
    actor=Depends(room_post_identity),
):
    with agent_wake_scope(agent_wake_publisher(request.app.state)):
        output = await post_room_message(
            db,
            actor,
            payload,
            id_chain=getattr(request.state, "id_chain", None),
            on_mutation=mutation_callback(request),
            request=request,
        )
    return await present_room(db, request, output)
