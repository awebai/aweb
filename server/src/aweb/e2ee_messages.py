from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

from awid.e2ee_keys import validate_encryption_key_assertion
from awid.signing import (
    VerifyResult,
    canonical_json_bytes,
    verify_signature,
)
from aweb.messaging.signatures import (
    MessageSignatureShapeError,
    validate_ed25519_message_signature,
)


E2EE_MESSAGE_VERSION = 2
E2EE_ENVELOPE_TYPE = "aweb.e2ee.message"
E2EE_SUITE = "aweb-e2ee-v2.x25519-hkdf-sha256-aes256gcm-ed25519"
E2EE_KEY_WRAP_ALGORITHM = "hpke-base-x25519-hkdf-sha256-aes256gcm"
E2EE_INGESTION_WINDOW = timedelta(minutes=5)


class E2EEEnvelopeError(ValueError):
    pass


class E2EERecipientKeyMismatch(E2EEEnvelopeError):
    """The envelope is addressed to keys other than the ones its delivery expects."""


def _b64_raw_decode(value: str, *, field: str) -> bytes:
    value = str(value or "").strip()
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except Exception as exc:
        raise E2EEEnvelopeError(f"invalid {field}") from exc


def _hash_bytes(data: bytes) -> str:
    return "sha256:" + base64.b64encode(hashlib.sha256(data).digest()).rstrip(
        b"="
    ).decode("ascii")


def _non_empty(value: Any) -> str:
    return str(value or "").strip()


def _add_non_empty(out: dict[str, Any], key: str, value: Any) -> None:
    value = _non_empty(value)
    if value:
        out[key] = value


def _identity_ref_map(ref: dict[str, Any], *, include_key_id: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    _add_non_empty(out, "address", ref.get("address"))
    _add_non_empty(out, "did", ref.get("did"))
    _add_non_empty(out, "stable_id", ref.get("stable_id"))
    _add_non_empty(out, "team_id", ref.get("team_id"))
    if include_key_id:
        _add_non_empty(out, "encryption_key_id", ref.get("encryption_key_id"))
    return out


def _recipient_ref_map(ref: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    _add_non_empty(out, "address", ref.get("address"))
    _add_non_empty(out, "did", ref.get("did"))
    _add_non_empty(out, "stable_id", ref.get("stable_id"))
    _add_non_empty(out, "team_id", ref.get("team_id"))
    _add_non_empty(out, "encryption_key_id", ref.get("encryption_key_id"))
    _add_non_empty(out, "wrap_id", ref.get("wrap_id"))
    return out


def _encryption_key_assertion_map(assertion: dict[str, Any]) -> dict[str, Any]:
    out = {
        "operation": _non_empty(assertion.get("operation")),
        "version": _non_empty(assertion.get("version")),
        "identity_did": _non_empty(assertion.get("identity_did")),
        "encryption_key_id": _non_empty(assertion.get("encryption_key_id")),
        "encryption_public_key": _non_empty(assertion.get("encryption_public_key")),
        "algorithm": _non_empty(assertion.get("algorithm")),
        "created_at": _non_empty(assertion.get("created_at")),
        "not_before": _non_empty(assertion.get("not_before")),
        "expires_at": _non_empty(assertion.get("expires_at")),
        "signature": _non_empty(assertion.get("signature")),
    }
    _add_non_empty(out, "identity_stable_id", assertion.get("identity_stable_id"))
    _add_non_empty(out, "custody", assertion.get("custody"))
    _add_non_empty(
        out, "previous_encryption_key_id", assertion.get("previous_encryption_key_id")
    )
    return out


def _routing_map(routing: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    _add_non_empty(out, "to", routing.get("to"))
    _add_non_empty(out, "to_did", routing.get("to_did"))
    _add_non_empty(out, "to_stable_id", routing.get("to_stable_id"))
    _add_non_empty(out, "delivery_origin", routing.get("delivery_origin"))
    _add_non_empty(
        out, "sender_observed_inbound_mode", routing.get("sender_observed_inbound_mode")
    )
    return out


def _crypto_map(
    crypto: dict[str, Any], *, include_ciphertext_hash: bool
) -> dict[str, Any]:
    out = {
        "suite": _non_empty(crypto.get("suite")),
        "content_nonce": _non_empty(crypto.get("content_nonce")),
        "ciphertext_size": int(crypto.get("ciphertext_size") or 0),
        "inner_header_hash": _non_empty(crypto.get("inner_header_hash")),
        "key_wraps_hash": _non_empty(crypto.get("key_wraps_hash")),
    }
    if include_ciphertext_hash:
        _add_non_empty(out, "ciphertext_hash", crypto.get("ciphertext_hash"))
    return out


def _key_wrap_map(wrap: dict[str, Any]) -> dict[str, Any]:
    out = {
        "wrap_id": _non_empty(wrap.get("wrap_id")),
        "recipient_encryption_key_id": _non_empty(
            wrap.get("recipient_encryption_key_id")
        ),
        "sender_encryption_key_id": _non_empty(wrap.get("sender_encryption_key_id")),
        "sender_did": _non_empty(wrap.get("sender_did")),
        "wrap_purpose": _non_empty(wrap.get("wrap_purpose")),
        "algorithm": _non_empty(wrap.get("algorithm")),
        "encapsulated_key": _non_empty(wrap.get("encapsulated_key")),
        "wrapped_cek": _non_empty(wrap.get("wrapped_cek")),
    }
    _add_non_empty(out, "recipient_stable_id", wrap.get("recipient_stable_id"))
    _add_non_empty(out, "recipient_did", wrap.get("recipient_did"))
    _add_non_empty(out, "recipient_address", wrap.get("recipient_address"))
    _add_non_empty(out, "sender_stable_id", wrap.get("sender_stable_id"))
    return out


def _envelope_map(
    envelope: dict[str, Any],
    *,
    include_signature: bool,
    include_ciphertext: bool,
    include_ciphertext_hash: bool,
) -> dict[str, Any]:
    crypto = envelope.get("crypto")
    if not isinstance(crypto, dict):
        raise E2EEEnvelopeError("encrypted envelope crypto must be an object")
    policy = envelope.get("policy")
    if not isinstance(policy, dict):
        raise E2EEEnvelopeError("encrypted envelope policy must be an object")
    out: dict[str, Any] = {
        "message_version": int(envelope.get("message_version") or 0),
        "envelope_type": _non_empty(envelope.get("envelope_type")),
        "kind": _non_empty(envelope.get("kind")),
        "message_id": _non_empty(envelope.get("message_id")),
        "conversation_id": _non_empty(envelope.get("conversation_id")),
        "created_at": _non_empty(envelope.get("created_at")),
        "expires_at": _non_empty(envelope.get("expires_at")),
        "from": _identity_ref_map(envelope.get("from") or {}, include_key_id=True),
        "routing": _routing_map(envelope.get("routing") or {}),
        "policy": {
            "requires_e2ee": bool(policy.get("requires_e2ee")),
            "legacy_plaintext_allowed": bool(policy.get("legacy_plaintext_allowed")),
        },
        "crypto": _crypto_map(crypto, include_ciphertext_hash=include_ciphertext_hash),
        "key_wraps": [_key_wrap_map(item) for item in envelope.get("key_wraps") or []],
        "signing_key_id": _non_empty(envelope.get("signing_key_id")),
    }
    sender_key = envelope.get("sender_encryption_key")
    if sender_key is not None:
        if not isinstance(sender_key, dict):
            raise E2EEEnvelopeError(
                "encrypted envelope sender_encryption_key must be an object"
            )
        out["sender_encryption_key"] = _encryption_key_assertion_map(sender_key)
    out["recipients"] = [
        _recipient_ref_map(item) for item in envelope.get("recipients") or []
    ]
    _add_non_empty(out, "reply_to_message_id", envelope.get("reply_to_message_id"))
    if include_ciphertext:
        out["ciphertext"] = _non_empty(envelope.get("ciphertext"))
    if include_signature:
        _add_non_empty(out, "signature", envelope.get("signature"))
    return out


def _hash_canonical(label: str, value: Any) -> str:
    try:
        return _hash_bytes(canonical_json_bytes(value))
    except Exception as exc:
        raise E2EEEnvelopeError(f"canonicalize {label}: {exc}") from exc


E2EE_WRAP_VERSION = "aweb-e2ee-wrap-v1"


def verify_e2ee_message_envelope_signature(envelope: dict[str, Any]) -> None:
    from_did = _non_empty((envelope.get("from") or {}).get("did"))
    if _non_empty(envelope.get("signing_key_id")) != from_did:
        raise E2EEEnvelopeError("e2ee envelope signing key does not match sender did")
    payload = canonical_json_bytes(
        _envelope_map(
            envelope,
            include_signature=False,
            include_ciphertext=True,
            include_ciphertext_hash=True,
        )
    )
    if (
        verify_signature(from_did, payload, _non_empty(envelope.get("signature")))
        != VerifyResult.VERIFIED
    ):
        raise E2EEEnvelopeError("invalid e2ee envelope signature")


def _parse_timestamp(value: Any, *, field: str) -> datetime:
    raw = _non_empty(value)
    if not raw:
        raise E2EEEnvelopeError(f"encrypted envelope {field} is required")
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except Exception as exc:
        raise E2EEEnvelopeError(f"invalid encrypted envelope {field}") from exc
    if dt.tzinfo is None:
        raise E2EEEnvelopeError(f"encrypted envelope {field} must include timezone")
    return dt.astimezone(timezone.utc)


def _validate_policy(policy: dict[str, Any]) -> None:
    if policy.get("requires_e2ee") is not True:
        raise E2EEEnvelopeError("encrypted envelope policy must require e2ee")
    if policy.get("legacy_plaintext_allowed") is not False:
        raise E2EEEnvelopeError(
            "encrypted envelope policy must forbid legacy plaintext"
        )


def _validate_ingestion_window(
    envelope: dict[str, Any], *, now: datetime | None = None
) -> None:
    created_at = _parse_timestamp(envelope.get("created_at"), field="created_at")
    expires_at = _parse_timestamp(envelope.get("expires_at"), field="expires_at")
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if expires_at <= created_at:
        raise E2EEEnvelopeError(
            "encrypted envelope expires_at must be after created_at"
        )
    if expires_at - created_at > E2EE_INGESTION_WINDOW:
        raise E2EEEnvelopeError(
            "encrypted envelope expiration exceeds ingestion window"
        )
    if now_utc > expires_at:
        raise E2EEEnvelopeError("encrypted envelope expired")
    if created_at - now_utc > E2EE_INGESTION_WINDOW:
        raise E2EEEnvelopeError(
            "encrypted envelope created_at is too far in the future"
        )


def _validate_hash(value: Any, *, field: str) -> str:
    value = _non_empty(value)
    if not value.startswith("sha256:"):
        raise E2EEEnvelopeError(f"encrypted envelope {field} must be a sha256 hash")
    encoded = value.removeprefix("sha256:")
    decoded = _b64_raw_decode(encoded, field=field)
    if len(decoded) != 32:
        raise E2EEEnvelopeError(f"encrypted envelope {field} must be 32 bytes")
    return value


def _validate_key_wrap_structure(wrap: dict[str, Any], *, index: int) -> None:
    if not isinstance(wrap, dict):
        raise E2EEEnvelopeError("encrypted envelope key_wraps must contain objects")
    purpose = _non_empty(wrap.get("wrap_purpose"))
    if purpose not in {"delivery", "sender_copy"}:
        raise E2EEEnvelopeError("encrypted envelope key wrap has invalid purpose")
    if _non_empty(wrap.get("algorithm")) != E2EE_KEY_WRAP_ALGORITHM:
        raise E2EEEnvelopeError("encrypted envelope key wrap has unsupported algorithm")
    for field in (
        "wrap_id",
        "recipient_encryption_key_id",
        "sender_encryption_key_id",
        "sender_did",
    ):
        if not _non_empty(wrap.get(field)):
            raise E2EEEnvelopeError(
                f"encrypted envelope key wrap {index} missing {field}"
            )
    _validate_hash(wrap.get("wrap_id"), field=f"key_wraps[{index}].wrap_id")
    _validate_hash(
        wrap.get("recipient_encryption_key_id"),
        field=f"key_wraps[{index}].recipient_encryption_key_id",
    )
    _validate_hash(
        wrap.get("sender_encryption_key_id"),
        field=f"key_wraps[{index}].sender_encryption_key_id",
    )
    if (
        len(
            _b64_raw_decode(
                _non_empty(wrap.get("encapsulated_key")),
                field=f"key_wraps[{index}].encapsulated_key",
            )
        )
        != 32
    ):
        raise E2EEEnvelopeError(
            "encrypted envelope key wrap encapsulated key must be 32 bytes"
        )
    if (
        len(
            _b64_raw_decode(
                _non_empty(wrap.get("wrapped_cek")),
                field=f"key_wraps[{index}].wrapped_cek",
            )
        )
        < 48
    ):
        raise E2EEEnvelopeError("encrypted envelope key wrap wrapped CEK is too short")


def validate_e2ee_message_envelope(
    envelope: dict[str, Any],
    *,
    kind: str,
    message_id: str,
    conversation_id: str,
    sender_did: str,
    sender_stable_id: str | None,
    recipients: list[dict[str, str | None]],
    now: datetime | None = None,
) -> None:
    if not isinstance(envelope, dict):
        raise E2EEEnvelopeError("encrypted_envelope must be an object")
    kind = _non_empty(kind)
    if kind not in {"mail", "chat"}:
        raise E2EEEnvelopeError("unsupported encrypted envelope kind")
    if int(envelope.get("message_version") or 0) != E2EE_MESSAGE_VERSION:
        raise E2EEEnvelopeError("unsupported encrypted message_version")
    if _non_empty(envelope.get("envelope_type")) != E2EE_ENVELOPE_TYPE:
        raise E2EEEnvelopeError("unsupported encrypted envelope_type")
    if _non_empty(envelope.get("kind")) != kind:
        raise E2EEEnvelopeError(f"encrypted envelope kind must be {kind}")
    if _non_empty(envelope.get("message_id")) != str(message_id):
        raise E2EEEnvelopeError("encrypted envelope message_id mismatch")
    if _non_empty(envelope.get("conversation_id")) != str(conversation_id):
        raise E2EEEnvelopeError("encrypted envelope conversation_id mismatch")
    policy = envelope.get("policy")
    if not isinstance(policy, dict):
        raise E2EEEnvelopeError("encrypted envelope policy must be an object")
    _validate_policy(policy)
    _validate_ingestion_window(envelope, now=now)

    from_ref = envelope.get("from") or {}
    if not isinstance(from_ref, dict):
        raise E2EEEnvelopeError("encrypted envelope sender must be an object")
    if _non_empty(from_ref.get("did")) != sender_did:
        raise E2EEEnvelopeError("encrypted envelope sender did mismatch")
    if sender_stable_id and _non_empty(from_ref.get("stable_id")) != sender_stable_id:
        raise E2EEEnvelopeError("encrypted envelope sender stable id mismatch")
    if _non_empty(envelope.get("signing_key_id")) != sender_did:
        raise E2EEEnvelopeError("encrypted envelope signing key mismatch")
    sender_key_id = _non_empty(from_ref.get("encryption_key_id"))
    if not sender_key_id:
        raise E2EEEnvelopeError("encrypted envelope sender missing key binding")
    sender_encryption_key = envelope.get("sender_encryption_key")
    if sender_encryption_key is not None:
        if not isinstance(sender_encryption_key, dict):
            raise E2EEEnvelopeError(
                "encrypted envelope sender_encryption_key must be an object"
            )
        assertion_time = _parse_timestamp(
            envelope.get("created_at"), field="created_at"
        )
        try:
            validate_encryption_key_assertion(
                sender_encryption_key,
                current_did_key=sender_did,
                stable_id=sender_stable_id,
                now=assertion_time,
            )
        except Exception as exc:
            raise E2EEEnvelopeError(f"sender encryption key assertion: {exc}") from exc
        if _non_empty(sender_encryption_key.get("encryption_key_id")) != sender_key_id:
            raise E2EEEnvelopeError("sender encryption key assertion id mismatch")

    if not recipients:
        raise E2EEEnvelopeError(
            "encrypted envelope requires at least one delivery recipient"
        )
    envelope_recipients = envelope.get("recipients") or []
    if len(envelope_recipients) != len(recipients):
        raise E2EEEnvelopeError("encrypted envelope recipient count mismatch")
    expected_by_did = {
        _non_empty(item.get("did")): item
        for item in recipients
        if _non_empty(item.get("did"))
    }
    if len(expected_by_did) != len(recipients):
        raise E2EEEnvelopeError(
            "encrypted envelope expected recipients must have unique dids"
        )
    envelope_recipients_by_did: dict[str, dict[str, Any]] = {}
    for recipient in envelope_recipients:
        if not isinstance(recipient, dict):
            raise E2EEEnvelopeError("encrypted envelope recipient must be an object")
        recipient_did = _non_empty(recipient.get("did"))
        if not recipient_did:
            raise E2EEEnvelopeError("encrypted envelope recipient did is required")
        if recipient_did in envelope_recipients_by_did:
            raise E2EEEnvelopeError("encrypted envelope duplicate recipient did")
        envelope_recipients_by_did[recipient_did] = recipient
    if set(envelope_recipients_by_did) != set(expected_by_did):
        raise E2EERecipientKeyMismatch("encrypted envelope recipient did mismatch")
    for recipient_did, expected in expected_by_did.items():
        recipient = envelope_recipients_by_did[recipient_did]
        expected_stable_id = _non_empty(expected.get("stable_id"))
        expected_address = _non_empty(expected.get("address"))
        if recipient_did.startswith("did:key:") and not expected_stable_id:
            # A remote local-only did:key participant can carry server-visible
            # transport hints such as alias/address. Those hints are not AWID
            # identity authority and are intentionally omitted from the
            # encrypted recipient binding.
            expected_stable_id = ""
            expected_address = ""
        if (
            expected_stable_id
            and _non_empty(recipient.get("stable_id")) != expected_stable_id
        ):
            raise E2EEEnvelopeError("encrypted envelope recipient stable id mismatch")
        if (
            expected_address
            and _non_empty(recipient.get("address")) != expected_address
        ):
            raise E2EEEnvelopeError("encrypted envelope recipient address mismatch")
        recipient_key_id = _non_empty(recipient.get("encryption_key_id"))
        recipient_wrap_id = _non_empty(recipient.get("wrap_id"))
        if not recipient_key_id or not recipient_wrap_id:
            raise E2EEEnvelopeError("encrypted envelope recipient missing key binding")

    crypto = envelope.get("crypto") or {}
    if _non_empty(crypto.get("suite")) != E2EE_SUITE:
        raise E2EEEnvelopeError("unsupported encrypted crypto suite")
    if (
        len(
            _b64_raw_decode(
                _non_empty(crypto.get("content_nonce")), field="content_nonce"
            )
        )
        != 12
    ):
        raise E2EEEnvelopeError("encrypted envelope content_nonce must be 12 bytes")
    for field in ("ciphertext_hash", "inner_header_hash", "key_wraps_hash"):
        _validate_hash(crypto.get(field), field=field)
    ciphertext = _b64_raw_decode(
        _non_empty(envelope.get("ciphertext")), field="ciphertext"
    )
    if len(ciphertext) < 16:
        raise E2EEEnvelopeError("encrypted envelope ciphertext is too short")
    if _hash_bytes(ciphertext) != _non_empty(crypto.get("ciphertext_hash")):
        raise E2EEEnvelopeError("ciphertext hash mismatch")
    if len(ciphertext) != int(crypto.get("ciphertext_size") or 0):
        raise E2EEEnvelopeError("ciphertext size mismatch")
    key_wraps = envelope.get("key_wraps") or []
    if not isinstance(key_wraps, list):
        raise E2EEEnvelopeError("encrypted envelope key_wraps must be an array")
    for index, wrap in enumerate(key_wraps):
        _validate_key_wrap_structure(wrap, index=index)
    delivery_wraps = [
        wrap
        for wrap in key_wraps
        if isinstance(wrap, dict) and _non_empty(wrap.get("wrap_purpose")) == "delivery"
    ]
    sender_copy_wraps = [
        wrap
        for wrap in key_wraps
        if isinstance(wrap, dict)
        and _non_empty(wrap.get("wrap_purpose")) == "sender_copy"
    ]
    if len(delivery_wraps) != len(envelope_recipients_by_did):
        raise E2EEEnvelopeError("encrypted envelope delivery key wrap count mismatch")
    if len(sender_copy_wraps) != 1:
        raise E2EEEnvelopeError(
            "encrypted envelope requires exactly one sender_copy key wrap"
        )
    delivery_wraps_by_did: dict[str, dict[str, Any]] = {}
    for wrap in delivery_wraps:
        wrap_recipient_did = _non_empty(wrap.get("recipient_did"))
        if wrap_recipient_did in delivery_wraps_by_did:
            raise E2EEEnvelopeError(
                "encrypted envelope duplicate delivery wrap recipient"
            )
        delivery_wraps_by_did[wrap_recipient_did] = wrap
    if set(delivery_wraps_by_did) != set(envelope_recipients_by_did):
        raise E2EEEnvelopeError(
            "encrypted envelope delivery wrap recipient did mismatch"
        )
    for recipient_did, recipient in envelope_recipients_by_did.items():
        expected = expected_by_did[recipient_did]
        delivery_wrap = delivery_wraps_by_did[recipient_did]
        expected_stable_id = _non_empty(expected.get("stable_id"))
        expected_address = _non_empty(expected.get("address"))
        if recipient_did.startswith("did:key:") and not expected_stable_id:
            expected_stable_id = ""
            expected_address = ""
        recipient_key_id = _non_empty(recipient.get("encryption_key_id"))
        recipient_wrap_id = _non_empty(recipient.get("wrap_id"))
        if (
            expected_stable_id
            and _non_empty(delivery_wrap.get("recipient_stable_id"))
            != expected_stable_id
        ):
            raise E2EEEnvelopeError(
                "encrypted envelope delivery wrap recipient stable id mismatch"
            )
        if (
            expected_address
            and _non_empty(delivery_wrap.get("recipient_address")) != expected_address
        ):
            raise E2EEEnvelopeError(
                "encrypted envelope delivery wrap recipient address mismatch"
            )
        if (
            _non_empty(delivery_wrap.get("recipient_encryption_key_id"))
            != recipient_key_id
        ):
            raise E2EEEnvelopeError(
                "encrypted envelope delivery wrap recipient key mismatch"
            )
        if _non_empty(delivery_wrap.get("wrap_id")) != recipient_wrap_id:
            raise E2EEEnvelopeError("encrypted envelope delivery wrap id mismatch")
    sender_copy_wrap = sender_copy_wraps[0]
    if _non_empty(sender_copy_wrap.get("sender_did")) != sender_did:
        raise E2EEEnvelopeError("encrypted envelope sender_copy sender did mismatch")
    if (
        sender_stable_id
        and _non_empty(sender_copy_wrap.get("sender_stable_id")) != sender_stable_id
    ):
        raise E2EEEnvelopeError(
            "encrypted envelope sender_copy sender stable id mismatch"
        )
    if _non_empty(sender_copy_wrap.get("recipient_did")) != sender_did:
        raise E2EEEnvelopeError("encrypted envelope sender_copy recipient did mismatch")
    if (
        sender_stable_id
        and _non_empty(sender_copy_wrap.get("recipient_stable_id")) != sender_stable_id
    ):
        raise E2EEEnvelopeError(
            "encrypted envelope sender_copy recipient stable id mismatch"
        )
    if _non_empty(sender_copy_wrap.get("recipient_encryption_key_id")) != sender_key_id:
        raise E2EEEnvelopeError("encrypted envelope sender_copy recipient key mismatch")
    key_wraps_hash = _hash_canonical(
        "key_wraps",
        [_key_wrap_map(item) for item in key_wraps],
    )
    if key_wraps_hash != _non_empty(crypto.get("key_wraps_hash")):
        raise E2EEEnvelopeError("key_wraps hash mismatch")

    signature = _non_empty(envelope.get("signature"))
    try:
        validate_ed25519_message_signature(signature)
    except MessageSignatureShapeError as exc:
        raise E2EEEnvelopeError(str(exc)) from exc
    payload = canonical_json_bytes(
        _envelope_map(
            envelope,
            include_signature=False,
            include_ciphertext=True,
            include_ciphertext_hash=True,
        )
    )
    if verify_signature(sender_did, payload, signature) != VerifyResult.VERIFIED:
        raise E2EEEnvelopeError("invalid encrypted envelope signature")


_STRICT_IDENTITY_FIELDS = dict.fromkeys(
    ("address", "did", "stable_id", "team_id", "encryption_key_id"),
    str,
)
_STRICT_ENVELOPE_FIELDS: dict[str, Any] = {
    **dict.fromkeys(
        (
            "envelope_type",
            "kind",
            "message_id",
            "conversation_id",
            "created_at",
            "expires_at",
            "reply_to_message_id",
            "signing_key_id",
            "ciphertext",
            "signature",
        ),
        str,
    ),
    "message_version": int,
    "from": _STRICT_IDENTITY_FIELDS,
    "recipients": [{**_STRICT_IDENTITY_FIELDS, "wrap_id": str}],
    "routing": dict.fromkeys(
        (
            "to",
            "to_did",
            "to_stable_id",
            "delivery_origin",
            "sender_observed_inbound_mode",
        ),
        str,
    ),
    "policy": {"requires_e2ee": bool, "legacy_plaintext_allowed": bool},
    "crypto": {
        **dict.fromkeys(
            (
                "suite",
                "content_nonce",
                "ciphertext_hash",
                "inner_header_hash",
                "key_wraps_hash",
            ),
            str,
        ),
        "ciphertext_size": int,
    },
    "key_wraps": [
        dict.fromkeys(
            (
                "wrap_id",
                "recipient_encryption_key_id",
                "sender_encryption_key_id",
                "sender_did",
                "wrap_purpose",
                "algorithm",
                "encapsulated_key",
                "wrapped_cek",
                "recipient_stable_id",
                "recipient_did",
                "recipient_address",
                "sender_stable_id",
            ),
            str,
        )
    ],
    "sender_encryption_key": dict.fromkeys(
        (
            "operation",
            "version",
            "identity_did",
            "encryption_key_id",
            "encryption_public_key",
            "algorithm",
            "created_at",
            "not_before",
            "expires_at",
            "signature",
            "identity_stable_id",
            "custody",
            "previous_encryption_key_id",
        ),
        str,
    ),
}


def _validate_strict_envelope_object(
    value: Any, fields: dict[str, Any], *, path: str
) -> None:
    if type(value) is not dict:
        raise E2EEEnvelopeError(f"{path} must be an object")
    if value.keys() - fields.keys():
        # Report the structural location without echoing arbitrary fields or
        # values from an envelope that may have leaked plaintext.
        raise E2EEEnvelopeError(f"{path} has unknown fields")
    for name, item in value.items():
        expected = fields[name]
        location = f"{path}.{name}"
        if isinstance(expected, dict):
            _validate_strict_envelope_object(item, expected, path=location)
        elif isinstance(expected, list):
            if type(item) is not list:
                raise E2EEEnvelopeError(f"{location} must be an array")
            for index, element in enumerate(item):
                _validate_strict_envelope_object(
                    element, expected[0], path=f"{location}[{index}]"
                )
        elif type(item) is not expected:
            raise E2EEEnvelopeError(f"{location} must have type {expected.__name__}")


def validate_strict_e2ee_message_envelope(
    envelope: dict[str, Any],
    *,
    kind: str,
    message_id: str,
    conversation_id: str,
    sender_did: str,
    sender_stable_id: str | None,
    recipients: list[dict[str, str | None]],
    now: datetime | None = None,
) -> None:
    """Validate a closed, strictly typed encrypted-v2 mail or chat envelope.

    Raises E2EEEnvelopeError for unknown fields at any level or wrong JSON
    types, then applies the normal signature, crypto and trusted binding
    checks. Optional fields may be omitted; present optional string fields
    may be empty but cannot be null. The caller's envelope is not normalized
    or changed. Supply expected bindings from trusted inputs, not the envelope.
    """
    _validate_strict_envelope_object(
        envelope, _STRICT_ENVELOPE_FIELDS, path="encrypted_envelope"
    )
    validate_e2ee_message_envelope(
        envelope,
        kind=kind,
        message_id=message_id,
        conversation_id=conversation_id,
        sender_did=sender_did,
        sender_stable_id=sender_stable_id,
        recipients=recipients,
        now=now,
    )


def validate_e2ee_mail_envelope(
    envelope: dict[str, Any],
    *,
    message_id: str,
    conversation_id: str,
    sender_did: str,
    sender_stable_id: str | None,
    recipient_did: str,
    recipient_stable_id: str | None,
    recipient_address: str | None,
    now: datetime | None = None,
) -> None:
    validate_e2ee_message_envelope(
        envelope,
        kind="mail",
        message_id=message_id,
        conversation_id=conversation_id,
        sender_did=sender_did,
        sender_stable_id=sender_stable_id,
        recipients=[
            {
                "did": recipient_did,
                "stable_id": recipient_stable_id,
                "address": recipient_address,
            }
        ],
        now=now,
    )


def encrypted_message_storage_metadata(envelope: dict[str, Any]) -> dict[str, Any]:
    crypto = envelope.get("crypto") or {}
    signed_payload = canonical_json_bytes(
        _envelope_map(
            envelope,
            include_signature=False,
            include_ciphertext=True,
            include_ciphertext_hash=True,
        )
    )
    return {
        "encrypted_ciphertext": _non_empty(envelope.get("ciphertext")),
        "encrypted_key_wraps": [
            _key_wrap_map(item) for item in envelope.get("key_wraps") or []
        ],
        "encrypted_ciphertext_hash": _non_empty(crypto.get("ciphertext_hash")),
        "encrypted_ciphertext_size": int(crypto.get("ciphertext_size") or 0),
        "encrypted_key_wraps_hash": _non_empty(crypto.get("key_wraps_hash")),
        "encrypted_inner_header_hash": _non_empty(crypto.get("inner_header_hash")),
        "encrypted_suite": _non_empty(crypto.get("suite")),
        "encrypted_signing_key_id": _non_empty(envelope.get("signing_key_id")),
        "signed_envelope_hash": _hash_bytes(signed_payload),
    }
