"""Strict genesis-anchored DID-log verification for external federation."""

from __future__ import annotations

import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Mapping, Sequence

from awid.did import public_key_from_did, stable_id_from_did_key, validate_stable_id
from awid.federation_errors import FederationAuthorityError
from awid.log import identity_state_hash, log_entry_payload
from awid.signature_wire import Base64Profile, decode_base64
from awid.signing import verify_did_key_signature

MAX_SAFE_SEQUENCE = 2**53 - 1
MAX_LOG_ENTRIES = 4096
_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
# ASCII digits only; Z or a +hh:mm/-hh:mm offset. The hour is bounded here, since
# Python 3.14 reads 24:00:00 as the next midnight and the Go verifier refuses it.
_TIMESTAMP = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-9]{2}:[0-9]{2}(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)


@dataclass(frozen=True)
class IdentityCheckpoint:
    seq: int
    entry_hash: str
    state_hash: str
    current_did_key: str
    revision: int


@dataclass(frozen=True)
class VerifiedIdentityLog:
    seq: int
    entry_hash: str
    state_hash: str
    current_did_key: str
    contains_checkpoint: bool


class IdentityLogEntryError(ValueError):
    """The entry is not one its identity's DID log may hold."""


class MalformedLogEntryError(IdentityLogEntryError):
    """A field is not spelled as the log's grammar requires."""


class LogEntrySignatureError(IdentityLogEntryError):
    """The signature does not verify under ``authorized_by``."""


def _invalid(
    *, did_aw: str | None = None, seq: int | None = None
) -> FederationAuthorityError:
    return FederationAuthorityError(
        "sender_did_log_invalid",
        did_aw=did_aw,
        observed_sequence=seq,
    )


def _require_sequence(value: object, *, did_aw: str | None = None) -> int:
    if type(value) is not int or value < 1 or value > MAX_SAFE_SEQUENCE:
        raise _invalid(did_aw=did_aw)
    return value


def _entry_text(entry: Mapping[str, object], name: str) -> str:
    value = entry.get(name)
    if not isinstance(value, str) or not value or value != value.strip():
        raise MalformedLogEntryError(
            f"{name} must be non-empty text without surrounding whitespace"
        )
    return value


def _entry_hash_text(value: object, name: str) -> str:
    if not isinstance(value, str) or not _HEX_256.fullmatch(value):
        raise MalformedLogEntryError(f"{name} must be 64 lowercase hex characters")
    return value


def _entry_timestamp(entry: Mapping[str, object]) -> str:
    timestamp = _entry_text(entry, "timestamp")
    try:
        if not _TIMESTAMP.fullmatch(timestamp):
            raise ValueError
        datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MalformedLogEntryError(
            "timestamp must be RFC 3339 with second precision and Z or an offset"
        ) from exc
    return timestamp


def _entry_signature(entry: Mapping[str, object]) -> str:
    signature = entry.get("signature")
    try:
        if not isinstance(signature, str):
            raise ValueError
        decoded = decode_base64(signature, profile=Base64Profile.UNPADDED_STANDARD)
        if len(decoded) != 64:
            raise ValueError
    except (binascii.Error, ValueError) as exc:
        raise MalformedLogEntryError(
            "signature must be 64 bytes in unpadded standard base64"
        ) from exc
    return signature


def verify_log_entry(
    *,
    did_aw: str,
    entry: Mapping[str, object],
    previous: IdentityCheckpoint | None = None,
) -> VerifiedIdentityLog:
    """Check one signed DID-log entry: its grammar, its signature, its content.

    The registry stores no entry this refuses, and every verifier of a log
    applies it, so a stored log stays verifiable. ``previous`` is the entry
    before this one; without it a rotation is checked only within itself and
    does not show that it extends the identity's log.
    """
    seq = entry.get("seq")
    if type(seq) is not int or seq < 1 or seq > MAX_SAFE_SEQUENCE:
        raise MalformedLogEntryError("seq must be a positive integer")
    operation = _entry_text(entry, "operation")
    new_did_key = _entry_text(entry, "new_did_key")
    authorized_by = _entry_text(entry, "authorized_by")
    timestamp = _entry_timestamp(entry)
    state_hash = _entry_hash_text(entry.get("state_hash"), "state_hash")
    previous_key = entry.get("previous_did_key")
    if previous_key is not None:
        previous_key = _entry_text(entry, "previous_did_key")
    previous_hash = entry.get("prev_entry_hash")
    if previous_hash is not None:
        previous_hash = _entry_hash_text(previous_hash, "prev_entry_hash")
    signature = _entry_signature(entry)
    try:
        for did_key in (new_did_key, authorized_by, previous_key):
            if did_key is not None:
                public_key_from_did(did_key)
    except ValueError as exc:
        raise IdentityLogEntryError(str(exc)) from exc

    payload = log_entry_payload(
        did_aw=did_aw,
        seq=seq,
        operation=operation,
        previous_did_key=previous_key,
        new_did_key=new_did_key,
        prev_entry_hash=previous_hash,
        state_hash=state_hash,
        authorized_by=authorized_by,
        timestamp=timestamp,
    )
    try:
        verify_did_key_signature(
            did_key=authorized_by, payload=payload, signature_b64=signature
        )
    except ValueError as exc:
        raise LogEntrySignatureError("invalid proof") from exc

    if state_hash != identity_state_hash(did_aw=did_aw, current_did_key=new_did_key):
        raise IdentityLogEntryError("state_hash mismatch")
    if seq == 1:
        if operation not in {"create", "register_did"}:
            raise IdentityLogEntryError("the first entry must register the identity")
        if previous_key is not None or previous_hash is not None:
            raise IdentityLogEntryError("the first entry has no previous key or entry")
        if authorized_by != new_did_key:
            raise IdentityLogEntryError("authorized_by must equal new_did_key")
        if stable_id_from_did_key(new_did_key) != did_aw:
            raise IdentityLogEntryError("did_aw does not match new_did_key derivation")
    else:
        if operation != "rotate_key":
            raise IdentityLogEntryError("an entry after the first must rotate the key")
        if previous_key is None or previous_hash is None:
            raise IdentityLogEntryError("a rotation names its previous key and entry")
        if authorized_by != previous_key:
            raise IdentityLogEntryError("a rotation is authorized by the previous key")
        if previous is not None and (
            previous_key != previous.current_did_key
            or previous_hash != previous.entry_hash
        ):
            raise IdentityLogEntryError("the entry does not follow the previous one")
    return VerifiedIdentityLog(
        seq=seq,
        entry_hash=hashlib.sha256(payload).hexdigest(),
        state_hash=state_hash,
        current_did_key=new_did_key,
        contains_checkpoint=previous is not None,
    )


def _verify_entry(
    *,
    did_aw: str,
    current_did_key: object,
    entry: Mapping[str, object],
    previous: IdentityCheckpoint | None,
) -> VerifiedIdentityLog:
    """An entry as a registry serves it, with the hash it states."""
    seq = _require_sequence(entry.get("seq"), did_aw=did_aw)
    if entry.get("did_aw") not in (None, did_aw):
        raise _invalid(did_aw=did_aw, seq=seq)
    try:
        verified = verify_log_entry(did_aw=did_aw, entry=entry, previous=previous)
    except IdentityLogEntryError as exc:
        raise _invalid(did_aw=did_aw, seq=seq) from exc
    if entry.get("entry_hash") != verified.entry_hash:
        raise _invalid(did_aw=did_aw, seq=seq)
    if verified.current_did_key != current_did_key:
        raise FederationAuthorityError(
            "sender_current_key_mismatch",
            did_aw=did_aw,
            observed_sequence=seq,
        )
    return verified


def verify_identity_head(
    *,
    did_aw: str,
    current_did_key: str,
    entry: Mapping[str, object],
    checkpoint: IdentityCheckpoint | None = None,
) -> VerifiedIdentityLog:
    try:
        validate_stable_id(did_aw)
    except ValueError as exc:
        raise _invalid(did_aw=did_aw) from exc
    seq = _require_sequence(entry.get("seq"), did_aw=did_aw)
    if checkpoint is not None:
        if seq < checkpoint.seq:
            raise FederationAuthorityError(
                "sender_did_log_rollback", did_aw=did_aw, observed_sequence=seq
            )
        if seq == checkpoint.seq:
            if entry.get("entry_hash") != checkpoint.entry_hash:
                raise FederationAuthorityError(
                    "sender_did_log_split_view", did_aw=did_aw, observed_sequence=seq
                )
            if (
                entry.get("state_hash") != checkpoint.state_hash
                or entry.get("new_did_key") != checkpoint.current_did_key
            ):
                raise FederationAuthorityError(
                    "sender_did_log_split_view", did_aw=did_aw, observed_sequence=seq
                )
            return _verify_entry(
                did_aw=did_aw,
                current_did_key=current_did_key,
                entry=entry,
                previous=None
                if seq == 1
                else IdentityCheckpoint(
                    seq=seq - 1,
                    entry_hash=str(entry.get("prev_entry_hash")),
                    state_hash="",
                    current_did_key=str(entry.get("previous_did_key")),
                    revision=checkpoint.revision,
                ),
            )
        if seq != checkpoint.seq + 1:
            raise FederationAuthorityError(
                "sender_identity_unverifiable", did_aw=did_aw, observed_sequence=seq
            )
    elif seq > 1:
        # Verify internal cryptography before classifying it as unanchored.
        _verify_entry(
            did_aw=did_aw,
            current_did_key=current_did_key,
            entry=entry,
            previous=None,
        )
        raise FederationAuthorityError(
            "sender_identity_unverifiable", did_aw=did_aw, observed_sequence=seq
        )
    verified = _verify_entry(
        did_aw=did_aw,
        current_did_key=current_did_key,
        entry=entry,
        previous=checkpoint,
    )
    return VerifiedIdentityLog(
        seq=verified.seq,
        entry_hash=verified.entry_hash,
        state_hash=verified.state_hash,
        current_did_key=verified.current_did_key,
        contains_checkpoint=True,
    )


def verify_identity_log(
    *,
    did_aw: str,
    entries: Sequence[Mapping[str, object]],
    expected_current_did_key: str | None = None,
    checkpoint: IdentityCheckpoint | None = None,
) -> VerifiedIdentityLog:
    try:
        validate_stable_id(did_aw)
    except ValueError as exc:
        raise _invalid(did_aw=did_aw) from exc
    if not entries:
        raise FederationAuthorityError("sender_identity_unverifiable", did_aw=did_aw)
    if len(entries) > MAX_LOG_ENTRIES:
        raise FederationAuthorityError(
            "sender_identity_evidence_too_large", did_aw=did_aw
        )
    if any(not isinstance(entry, Mapping) for entry in entries):
        raise _invalid(did_aw=did_aw)
    if _require_sequence(entries[0].get("seq"), did_aw=did_aw) != 1:
        raise _invalid(did_aw=did_aw)

    previous: IdentityCheckpoint | None = None
    verified: VerifiedIdentityLog | None = None
    contains_checkpoint = checkpoint is None
    for index, entry in enumerate(entries):
        seq = _require_sequence(entry.get("seq"), did_aw=did_aw)
        if seq != index + 1:
            raise _invalid(did_aw=did_aw, seq=seq)
        verified = _verify_entry(
            did_aw=did_aw,
            current_did_key=entry.get("new_did_key"),
            entry=entry,
            previous=previous,
        )
        if checkpoint is not None and seq == checkpoint.seq:
            if (
                verified.entry_hash != checkpoint.entry_hash
                or verified.state_hash != checkpoint.state_hash
                or verified.current_did_key != checkpoint.current_did_key
            ):
                raise FederationAuthorityError(
                    "sender_did_log_split_view", did_aw=did_aw, observed_sequence=seq
                )
            contains_checkpoint = True
        previous = IdentityCheckpoint(
            seq=verified.seq,
            entry_hash=verified.entry_hash,
            state_hash=verified.state_hash,
            current_did_key=verified.current_did_key,
            revision=0,
        )
    assert verified is not None
    if checkpoint is not None and not contains_checkpoint:
        reason = (
            "sender_did_log_rollback"
            if verified.seq < checkpoint.seq
            else "sender_did_log_split_view"
        )
        raise FederationAuthorityError(
            reason, did_aw=did_aw, observed_sequence=verified.seq
        )
    if (
        expected_current_did_key is not None
        and verified.current_did_key != expected_current_did_key
    ):
        raise FederationAuthorityError(
            "sender_current_key_mismatch",
            did_aw=did_aw,
            observed_sequence=verified.seq,
        )
    return VerifiedIdentityLog(
        seq=verified.seq,
        entry_hash=verified.entry_hash,
        state_hash=verified.state_hash,
        current_did_key=verified.current_did_key,
        contains_checkpoint=contains_checkpoint,
    )


def decode_identity_key_resolution(body: bytes) -> dict[str, object]:
    try:
        value = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _invalid() from exc
    if not isinstance(value, dict):
        raise _invalid()
    head = value.get("log_head")
    if head is not None:
        if not isinstance(head, dict):
            raise _invalid()
        _require_sequence(
            head.get("seq"),
            did_aw=value.get("did_aw")
            if isinstance(value.get("did_aw"), str)
            else None,
        )
    return value
