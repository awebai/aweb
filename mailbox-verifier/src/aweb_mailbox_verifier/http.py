"""The verifier's HTTP surface: the two operations at the base URL, each
signed by the request's subject key as a bare-key v2 identity request (an
empty did_aw claim and no X-AWEB-DID-AW header). No account, no session."""

import asyncio
import hashlib
import json
import logging
from contextlib import asynccontextmanager

from awid.dns_auth import enforce_timestamp_skew, parse_didkey_auth, require_timestamp
from awid.request_auth import identity_auth_signature_payload
from awid.request_body_limit import RequestBodyLimitMiddleware
from awid.signing import verify_did_key_signature
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from .challenges import Refused, malformed, possession_unproved
from .store import Unavailable

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 16 * 1024


async def _signed_by(request: Request, audience: str):
    """The did:key that signed this bare-key v2 request, and its JSON body."""
    body = await request.body()
    try:
        key, signature = parse_didkey_auth(request.headers.get("Authorization"))
        timestamp = require_timestamp(request)
        enforce_timestamp_skew(timestamp)
        if "X-AWEB-DID-AW" in request.headers or not request.headers.get(
            "X-AWEB-Signed-Payload"
        ):
            raise ValueError("bare-key v2 request required")
        envelope = identity_auth_signature_payload(
            request,
            did_aw="",
            timestamp=timestamp,
            body_sha256=hashlib.sha256(body).hexdigest(),
            allowed_audiences=[audience],
        )
        if envelope.version != 2:
            raise ValueError("bare-key v2 request required")
        verify_did_key_signature(
            did_key=key, payload=envelope.canonical_payload, signature_b64=signature
        )
    except (HTTPException, ValueError):
        raise possession_unproved() from None
    try:
        return key, json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise malformed() from None


async def _forget(verifier, every):
    while True:
        try:
            await asyncio.to_thread(verifier.store.forget_expired, verifier.now())
        except Unavailable:
            logger.warning("Mailbox verifier retention cleanup failed", exc_info=True)
        await asyncio.sleep(every)


def create_app(verifier, *, forget_every=None):
    """The app; with forget_every (seconds), it deletes what retention no
    longer requires on that interval while it serves."""

    @asynccontextmanager
    async def lifespan(_app):
        task = (
            asyncio.create_task(_forget(verifier, forget_every))
            if forget_every
            else None
        )
        try:
            yield
        finally:
            if task is not None:
                task.cancel()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.verifier = verifier
    app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=MAX_BODY_BYTES)

    @app.middleware("http")
    async def no_store(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Refused)
    async def refused(_request, error):
        if error.status == 503:
            logger.warning("Mailbox verifier unavailable", exc_info=error.__cause__)
        return JSONResponse(
            {"code": error.code, **error.fields}, status_code=error.status
        )

    prefix = verifier.prefix

    @app.post(prefix + "/v1/mailbox-challenges")
    async def start(request: Request):
        key, body = await _signed_by(request, verifier.audience)
        client = request.client.host if request.client else ""
        answer = await app.state.verifier.start(key, body, client)
        return JSONResponse(answer, status_code=202)

    @app.post(prefix + "/v1/mailbox-challenges/{challenge_id}/complete")
    async def complete(challenge_id: str, request: Request):
        key, body = await _signed_by(request, verifier.audience)
        statement = await app.state.verifier.complete(challenge_id, key, body)
        return Response(statement, media_type="application/json")

    return app
