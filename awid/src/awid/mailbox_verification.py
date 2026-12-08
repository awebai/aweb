"""The mailbox-verification statement an email verifier signs for an ID issuer.

On the verified-email issuance path (docs/id-certificates.md, "Human issuance
and pending registration"), a verifier the issuer trusts attests that the
holder of one subject key proved control of one mailbox. The statement names
the verified address, the verifier, the issuer it is for (its audience), and
the exact signed certificate request it covers: its invitation, request ID,
digest, identity and subject key. It vouches for mailbox control only; it is
not human-presence evidence and grants no team access. The issuer checks it
against the request it is about to sign, with the verifier key it pinned.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Awaitable, Callable

from awid.id_certificate_request import parse_id_certificate_request
from awid.id_certificates import (
    IDCertificateError,
    _canonical,
    _decode_b64,
    verify_ed25519,
)

_PREFIX = b"aweb.mailbox-verification/1\n"
_TYPE = "aweb.mailbox-verification"
_MAX_BYTES = 4096
_FIELDS = {
    "v",
    "type",
    "verifier",
    "audience",
    "invitation_id",
    "request_id",
    "request_sha256",
    "subject",
    "address",
    "verified_at",
    "expires_at",
}
_TIME = "%Y-%m-%dT%H:%M:%SZ"
# A verifier's clock may run slightly ahead of the issuer's.
_CLOCK_SKEW = timedelta(seconds=60)
_MAX_LIFETIME = timedelta(hours=24)

# The verifier's address rule (aweb-cloud decisions/addresses.py): printable
# ASCII local part without spaces or "@", a dotted domain, stripped and
# lowercased. The issuer normalises the invitation's recipient by the same rule.
_ADDRESS = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+"
)
_ADDRESS_MAX = 254


def normalise_mailbox_address(text: str) -> str:
    """The address's normal form; IDCertificateError('address_invalid') for anything else."""
    if not isinstance(text, str):
        raise IDCertificateError("address_invalid")
    normal = text.strip().lower()
    if len(normal) > _ADDRESS_MAX or not _ADDRESS.fullmatch(normal):
        raise IDCertificateError("address_invalid")
    return normal


def mailbox_statement_signing_bytes(statement: dict[str, Any]) -> bytes:
    """The exact bytes the verifier signs."""
    return _PREFIX + _canonical(statement)


def _digest(request: bytes) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(request).digest()).rstrip(b"=").decode()
    )


def _time(value: datetime) -> str:
    if value.tzinfo is None:
        raise IDCertificateError("invalid_shape")
    return value.astimezone(UTC).strftime(_TIME)


def _parse_time(value: Any) -> datetime:
    if type(value) is not str:
        raise IDCertificateError("invalid_shape")
    try:
        parsed = datetime.strptime(value, _TIME).replace(tzinfo=UTC)
    except ValueError as exc:
        raise IDCertificateError("invalid_shape") from exc
    if parsed.strftime(_TIME) != value:
        raise IDCertificateError("invalid_shape")
    return parsed


def _person_request(request: bytes) -> dict[str, Any]:
    asked = parse_id_certificate_request(request)["request"]
    if asked["operation"] != "issue" or asked["kind"] != "human":
        raise IDCertificateError("invalid_shape")
    return asked


async def build_mailbox_statement(
    *,
    verifier: str,
    audience: str,
    request: bytes,
    address: str,
    verified_at: datetime,
    expires_at: datetime,
    signer: Callable[[bytes], tuple[str, bytes] | Awaitable[tuple[str, bytes]]],
) -> bytes:
    """The verifier's signed statement for one human issue request.

    ``request`` is the subject's exact signed request file; it must be a
    valid human issue request. The caller has established that the request's
    subject key completed an email check of ``address``. ``signer`` signs
    the statement's signing bytes once, with the verifier's own key.
    """
    asked = _person_request(request)
    statement = {
        "v": 1,
        "type": _TYPE,
        "verifier": verifier,
        "audience": audience,
        "invitation_id": asked["invitation_id"],
        "request_id": asked["request_id"],
        "request_sha256": _digest(request),
        "subject": {"id": asked["id"], "key": asked["subject_key"]},
        "address": normalise_mailbox_address(address),
        "verified_at": _time(verified_at),
        "expires_at": _time(expires_at),
    }
    if not verified_at < expires_at <= verified_at + _MAX_LIFETIME:
        raise IDCertificateError("invalid_shape")
    payload = mailbox_statement_signing_bytes(statement)
    answer = signer(payload)
    if inspect.isawaitable(answer):
        answer = await answer
    if type(answer) is not tuple or len(answer) != 2 or type(answer[0]) is not str:
        raise IDCertificateError("invalid_signature")
    verifier_key, signature = answer
    verify_ed25519(verifier_key, payload, signature)
    return _canonical(
        {
            "statement": statement,
            "signature": base64.urlsafe_b64encode(signature)
            .rstrip(b"=")
            .decode("ascii"),
        }
    )


def _decode(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes):
        raise IDCertificateError("invalid_shape")
    if len(raw) > _MAX_BYTES:
        raise IDCertificateError("bundle_too_large")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise IDCertificateError("invalid_json") from exc
    if _canonical(value) != raw:
        raise IDCertificateError("noncanonical_json")
    if type(value) is not dict or set(value) != {"statement", "signature"}:
        raise IDCertificateError("invalid_shape")
    statement = value["statement"]
    if (
        type(statement) is not dict
        or set(statement) != _FIELDS
        or type(statement["v"]) is not int
        or statement["v"] != 1
        or statement["type"] != _TYPE
        or type(statement["subject"]) is not dict
        or set(statement["subject"]) != {"id", "key"}
        or not all(
            type(statement[field]) is str for field in _FIELDS - {"v", "subject"}
        )
        or type(value["signature"]) is not str
    ):
        raise IDCertificateError("invalid_shape")
    return value


def verify_mailbox_statement(
    raw: bytes,
    *,
    verifier: str,
    verifier_key: str,
    audience: str,
    request: bytes,
    address: str,
    now: datetime,
) -> dict[str, Any]:
    """Check a statement for the exact request an issuer is about to sign.

    ``verifier`` and ``verifier_key`` are the verifier the issuer pinned for
    the invitation; ``audience`` is the issuer's own origin; ``request`` the
    exact request bytes being signed; ``address`` the invitation's fixed
    recipient. Returns the statement, or raises IDCertificateError naming
    the first failed binding. A statement for another request, key, address,
    verifier or issuer, or outside its window, never passes.
    """
    signed = _decode(raw)
    statement = signed["statement"]
    signature = _decode_b64(signed["signature"])
    verify_ed25519(verifier_key, mailbox_statement_signing_bytes(statement), signature)
    if statement["verifier"] != verifier:
        raise IDCertificateError("verifier_mismatch")
    if statement["audience"] != audience:
        raise IDCertificateError("audience_mismatch")
    asked = parse_id_certificate_request(request)["request"]
    if (
        statement["invitation_id"] != asked["invitation_id"]
        or statement["request_id"] != asked["request_id"]
        or statement["request_sha256"] != _digest(request)
        or statement["subject"] != {"id": asked["id"], "key": asked["subject_key"]}
    ):
        raise IDCertificateError("request_binding_mismatch")
    if statement["address"] != normalise_mailbox_address(address):
        raise IDCertificateError("address_mismatch")
    verified_at = _parse_time(statement["verified_at"])
    expires_at = _parse_time(statement["expires_at"])
    if expires_at <= verified_at:
        raise IDCertificateError("statement_window_invalid")
    if expires_at - verified_at > _MAX_LIFETIME:
        raise IDCertificateError("statement_lifetime_too_long")
    if now + _CLOCK_SKEW < verified_at:
        raise IDCertificateError("statement_not_yet_valid")
    if now >= expires_at:
        raise IDCertificateError("statement_expired")
    return statement
