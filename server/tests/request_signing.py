"""The one request signer of these tests: the request-bound envelope of
docs/team-auth-envelope-v2.md, for a team certificate or an identity alone.

Give an HTTP client `auth=team_auth(...)` or `auth=identity_auth(...)`: it signs
the method, target and body that are sent, for the origin that is called. When
the test reaches the server at another address than the server's public origin (a
proxy, a second listener), say `origin`, as a client signs for the service it is
set to. `signed_request_headers` signs a request that no HTTP client sends, or
one that a test changes afterwards.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone

import httpx

from awid.signing import canonical_json_bytes, sign_message


def signed_request_headers(
    signing_key: bytes,
    did_key: str,
    *,
    audience: str,
    method: str = "GET",
    path: str,
    body: bytes = b"",
    team_id: str | None = None,
    certificate: str | None = None,
    did_aw: str = "",
    **changes,
) -> dict[str, str]:
    """The headers of one signed request; `changes` replace signed claims."""
    timestamp = datetime.now(timezone.utc).isoformat()
    payload = canonical_json_bytes(
        {
            "v": 2,
            "aud": audience,
            "method": method,
            "path": path,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "timestamp": timestamp,
            **({"did_aw": did_aw} if team_id is None else {"team_id": team_id}),
            **changes,
        }
    )
    headers = {
        "Authorization": f"DIDKey {did_key} {sign_message(signing_key, payload)}",
        "X-AWEB-Timestamp": timestamp,
        "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(payload)
        .rstrip(b"=")
        .decode(),
    }
    if certificate is not None:
        headers["X-AWID-Team-Certificate"] = certificate
    if team_id is None and did_aw:
        headers["X-AWEB-DID-AW"] = did_aw
    return headers


class RequestSigner(httpx.Auth):
    requires_request_body = True

    def __init__(
        self, signing_key: bytes, did_key: str, *, origin: str | None = None, **claims
    ):
        self.signing_key, self.did_key, self.claims = signing_key, did_key, claims
        self.origin = origin

    def auth_flow(self, request: httpx.Request):
        origin = self.origin or request.url.copy_with(raw_path=b"/")
        request.headers.update(
            signed_request_headers(
                self.signing_key,
                self.did_key,
                audience=str(origin).rstrip("/"),
                method=request.method,
                path=request.url.raw_path.decode("ascii"),
                body=request.content,
                **self.claims,
            )
        )
        yield request


def team_auth(
    signing_key: bytes,
    did_key: str,
    team_id: str,
    certificate: str,
    *,
    origin: str | None = None,
) -> RequestSigner:
    return RequestSigner(
        signing_key, did_key, origin=origin, team_id=team_id, certificate=certificate
    )


def identity_auth(
    signing_key: bytes,
    did_key: str,
    did_aw: str | None = "",
    *,
    origin: str | None = None,
) -> RequestSigner:
    return RequestSigner(signing_key, did_key, origin=origin, did_aw=did_aw or "")
