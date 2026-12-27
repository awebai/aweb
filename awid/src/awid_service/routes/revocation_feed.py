"""Public reads for the registry's committed revocations and current key."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from awid.pagination import MAX_LIMIT

from awid_service.deps import get_db
from awid_service.id_tree_clock import app_clock
from awid_service.standing_feed import (
    FeedPlace,
    StandingFeedUnavailableError,
    StandingSigner,
    read_marked_range,
    read_signed_range,
)


router = APIRouter(prefix="/v1", tags=["registry-revocation-feed"])


def _signer(request: Request) -> StandingSigner:
    signer: StandingSigner | None = request.app.state.standing_signer
    if signer is None:
        raise HTTPException(status_code=503, detail="Standing feed unavailable")
    return signer


@router.get("/revocation-feed")
async def revocation_range(
    request: Request,
    response: Response,
    after: Annotated[str | None, Query(pattern=r"^(0|[1-9][0-9]{0,18})$")] = None,
    mark: Annotated[str | None, Query(pattern=r"^([0-9a-f-]{36})?$")] = None,
    db_infra=Depends(get_db),
) -> dict[str, Any]:
    """The feed after a position. A server that knows marks sends ``mark``,
    empty when it has none, and gets the form that names them."""
    signer = _signer(request)
    db = db_infra.get_manager("aweb")
    read = {
        "issuer": signer.issuer,
        "signing_key": signer.seed,
        "limit": MAX_LIMIT,
        "clock": app_clock(request.app),
    }
    try:
        if mark is None:
            result = await read_signed_range(db, after=int(after or "0"), **read)
        else:
            asked = None if after is None else FeedPlace(int(after), mark or None)
            result = await read_marked_range(db, asked=asked, **read)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except StandingFeedUnavailableError as exc:
        raise HTTPException(
            status_code=503, detail="Standing feed unavailable"
        ) from exc
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get("/registry/signing-key")
async def registry_signing_key(request: Request, response: Response) -> dict[str, str]:
    signer = _signer(request)
    response.headers["Cache-Control"] = "no-store"
    return {"did_key": signer.did_key}
