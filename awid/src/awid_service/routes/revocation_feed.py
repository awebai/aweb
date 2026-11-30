"""Public reads for the registry's committed revocations and current key."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from awid.pagination import MAX_LIMIT

from awid_service.deps import get_db
from awid_service.id_tree_clock import app_clock
from awid_service.standing_feed import (
    StandingFeedUnavailableError,
    StandingSigner,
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
    after: Annotated[str, Query(pattern=r"^(0|[1-9][0-9]{0,18})$")] = "0",
    db_infra=Depends(get_db),
) -> dict[str, str | list[str] | None]:
    signer = _signer(request)
    try:
        result = await read_signed_range(
            db_infra.get_manager("aweb"),
            issuer=signer.issuer,
            signing_key=signer.seed,
            after=int(after),
            limit=MAX_LIMIT,
            clock=app_clock(request.app),
        )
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
