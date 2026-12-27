"""What the routes share that take a statement signed by a machine's or a
team's own key, and not a member's request."""

from __future__ import annotations

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, ValidationError

from awid.signing import verify_did_key_signature


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


def refuse(status: int, code: str, message: str, **more) -> HTTPException:
    return HTTPException(status, detail={"code": code, "message": message, **more})


def malformed(what: str) -> HTTPException:
    return refuse(422, "validation_error", f"The {what} is malformed.")


def read_closed(model: type[Closed], text: str | bytes, what: str):
    try:
        return model.model_validate_json(text)
    except ValidationError:
        raise malformed(what) from None


def verify_signed(
    did_key: str, opens: bytes, text: str, signature: str, what: str
) -> None:
    """Require signature to be did_key's over opens, the statement's type, and
    text."""
    try:
        verify_did_key_signature(
            did_key=did_key, payload=opens + text.encode(), signature_b64=signature
        )
    except ValueError:
        raise refuse(
            403, "invalid_signature", f"The {what}'s signature did not verify."
        ) from None


def clock_wrong(**more) -> HTTPException:
    return refuse(
        422,
        "clock_wrong",
        "This computer's clock is wrong. Set it, then try again.",
        **more,
    )
