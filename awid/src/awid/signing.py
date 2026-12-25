"""Canonical JSON payload construction plus Ed25519 signing and verification."""

from __future__ import annotations

import base64
import binascii
import enum
import json
import logging
from itertools import count

from nacl.exceptions import BadSignatureError

from awid.did import public_key_from_did
from awid.signature_wire import decode_legacy_signature, sign_bytes, verify_bytes

logger = logging.getLogger(__name__)
_noncanonical_signature_counts = count(1)


def _record_signature_spelling(signature: str, raw: bytes) -> None:
    if signature == base64.b64encode(raw).rstrip(b"=").decode("ascii"):
        return
    value = next(_noncanonical_signature_counts)
    logger.info(
        "event=awid_noncanonical_signature_accepted value=%d",
        value,
        extra={"event": "awid_noncanonical_signature_accepted", "value": value},
    )


SIGNED_FIELDS = frozenset(
    {
        "body",
        "conversation_id",
        "from",
        "from_did",
        "from_stable_id",
        "hang_on",
        "message_id",
        "priority",
        "reply_to",
        "sender_leaving",
        "subject",
        "thread_act",
        "thread_line",
        "timestamp",
        "to",
        "to_did",
        "to_stable_id",
        "type",
        "wait_seconds",
    }
)


class VerifyResult(enum.Enum):
    VERIFIED = "verified"
    VERIFIED_CUSTODIAL = "verified_custodial"
    UNVERIFIED = "unverified"
    FAILED = "failed"


def canonical_json_bytes(fields: dict) -> bytes:
    return json.dumps(
        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_payload(fields: dict) -> bytes:
    filtered = {k: v for k, v in fields.items() if k in SIGNED_FIELDS}
    return canonical_json_bytes(filtered)


def load_signing_key_pem(pem: bytes) -> bytes:
    """Read the Ed25519 seed PEM written by the aw CLI's SaveSigningKey.

    The CLI stores a raw 32-byte seed in an ED25519 PRIVATE KEY block, not
    PKCS8. Return the seed accepted by sign_message and RegistryClient; key
    material never appears in an error message.
    """
    lines = pem.strip().splitlines()
    if (
        len(lines) < 3
        or lines[0] != b"-----BEGIN ED25519 PRIVATE KEY-----"
        or lines[-1] != b"-----END ED25519 PRIVATE KEY-----"
    ):
        raise ValueError("expected an ED25519 PRIVATE KEY PEM block")
    try:
        seed = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except binascii.Error:
        raise ValueError("invalid Ed25519 seed PEM encoding") from None
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must contain 32 bytes")
    return seed


def sign_message(private_key: bytes, payload: bytes) -> str:
    return (
        base64.b64encode(sign_bytes(key=private_key, payload=payload))
        .rstrip(b"=")
        .decode("ascii")
    )


def _decode_signature(signature_b64: str) -> bytes:
    return decode_legacy_signature(signature_b64)


def verify_signature_with_public_key(
    public_key: bytes, payload: bytes, signature_b64: str | None
) -> VerifyResult:
    if not signature_b64:
        return VerifyResult.UNVERIFIED
    try:
        sig_bytes = _decode_signature(signature_b64)
    except Exception:
        return VerifyResult.FAILED

    try:
        verify_bytes(key=public_key, payload=payload, signature=sig_bytes)
        _record_signature_spelling(signature_b64, sig_bytes)
        return VerifyResult.VERIFIED
    except BadSignatureError:
        return VerifyResult.FAILED
    except Exception:
        return VerifyResult.FAILED


def verify_signature(
    did: str | None, payload: bytes, signature_b64: str | None
) -> VerifyResult:
    if not did or not signature_b64:
        return VerifyResult.UNVERIFIED

    if not did.startswith("did:key:z"):
        return VerifyResult.UNVERIFIED

    try:
        public_key = public_key_from_did(did)
    except Exception:
        return VerifyResult.FAILED

    return verify_signature_with_public_key(public_key, payload, signature_b64)


def verify_did_key_signature(
    *, did_key: str, payload: bytes, signature_b64: str
) -> None:
    result = verify_signature(did_key, payload, signature_b64)
    if result != VerifyResult.VERIFIED:
        raise ValueError("invalid signature")
