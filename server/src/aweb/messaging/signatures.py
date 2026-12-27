"""Plaintext message signature shape and authenticated authorship."""

from __future__ import annotations

import base64
import binascii
import logging
from collections.abc import Mapping
from typing import Any

from awid.signing import verify_did_key_signature
from aweb.messaging.refusals import DeliveryRefusal, DeliveryRefusalCode
from http import HTTPStatus

logger = logging.getLogger(__name__)

INVALID_MESSAGE_SIGNATURE = (
    "The message signature does not verify. "
    "Sign the message again with the authenticated sender's key and resend it."
)


def names_own_sender(signed: object, *own: str | None) -> bool:
    """A sender field in signed bytes names the authenticated sender, or nothing.

    ``own`` is what the server authenticated for that field. Signed plaintext
    and encrypted envelopes are held to it alike.
    """
    value = str(signed or "").strip()
    return not value or value in {str(item or "").strip() for item in own}


def require_envelope_sender_address(
    envelope: Mapping[str, Any], *, address: str | None
) -> None:
    """The address an encrypted message names for its sender is the sender's own.

    ``address`` is the one the server authenticated for this sender, as the
    signed plaintext check takes it (sender_signature_address). An envelope
    may name none.
    """
    if names_own_sender((envelope.get("from") or {}).get("address"), address):
        return
    raise DeliveryRefusal(
        status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
        code=DeliveryRefusalCode.SENDER_ADDRESS_MISMATCH,
        headers={"X-AWEB-Error-Code": DeliveryRefusalCode.SENDER_ADDRESS_MISMATCH},
        detail="The sender address in this message is not the one this team's certificate names; update aweb and send the message again.",
    )


def require_verified_message_signature(
    *, signed_payload: str, signature: str, did_key: str
) -> None:
    """Authenticate original bytes under the transport sender's key.

    Implements Direct Address Send Protocol (docs/identity-messaging-contract.md:158-170).
    """
    try:
        verify_did_key_signature(
            did_key=did_key,
            payload=signed_payload.encode("utf-8"),
            signature_b64=signature,
        )
    except ValueError as exc:
        logger.warning("message_signature_invalid")
        raise DeliveryRefusal(
            status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
            detail=INVALID_MESSAGE_SIGNATURE,
        ) from exc


ED25519_SIGNATURE_BYTES = 64


class MessageSignatureShapeError(ValueError):
    """Raised when a mail or chat signature cannot be an Ed25519 signature."""


def validate_ed25519_message_signature(signature: str) -> None:
    """Require valid RFC 4648 standard-base64 that decodes to 64 bytes."""
    try:
        decoded = base64.b64decode(
            signature + "=" * (-len(signature) % 4),
            validate=True,
        )
    except (binascii.Error, ValueError) as exc:
        raise MessageSignatureShapeError("signature must be valid base64") from exc

    if len(decoded) != ED25519_SIGNATURE_BYTES:
        raise MessageSignatureShapeError(
            f"signature must decode to {ED25519_SIGNATURE_BYTES} bytes"
        )
