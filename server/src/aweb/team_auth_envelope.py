"""The shared AWID request envelope, and this server's refusal of a bad one."""

from fastapi import HTTPException

from awid.request_auth import (
    MissingSignedPayload,
    TEAM_AUTH_ENVELOPE_V2 as TEAM_AUTH_ENVELOPE_V2,
    TeamAuthEnvelope as TeamAuthEnvelope,
    canonical_audiences as canonical_audiences,
    decode_signed_payload_header as decode_signed_payload_header,
    identity_auth_signature_payload as identity_auth_signature_payload,
    raw_request_target as raw_request_target,
    team_auth_signature_payload as team_auth_signature_payload,
)


def envelope_refusal(error: ValueError) -> HTTPException:
    """The 401 for an envelope the shared parser rejects, on either lane."""
    detail: str | dict[str, str] = str(error)
    if isinstance(error, MissingSignedPayload):
        # Released programs send this: docs/team-auth-envelope-v2.md names them.
        detail = {
            "code": "client_too_old",
            "message": (
                "This program is too old for this server. "
                "Use the aweb client, which has its own channel."
            ),
        }
    return HTTPException(status_code=401, detail=detail)
