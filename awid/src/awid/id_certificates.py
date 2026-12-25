"""Pure codecs and ancestry for docs/id-certificates.md; no authentication I/O.

A certificate signature alone establishes neither issuance authority nor current
validity. The chain verifier must check independently supplied authority/status.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import inspect
import json
import math
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Awaitable, Callable

from nacl.exceptions import BadSignatureError

from awid.did import public_key_from_did, validate_stable_id
from awid.federation_errors import FederationAuthorityError
from awid.identity_log_verify import verify_identity_log
from awid.signature_wire import (
    Base64Profile,
    Ed25519Profile,
    decode_base64,
    verify_bytes,
)
from awid.utc_timestamps import parse_utc_seconds

ID_CERTIFICATE_PREFIX = b"aweb.id-certificate/1\n"
ID_CHAIN_MAX_DEPTH = 8
# An identity rotates its key at most this often in its life. Its history is
# served whole, so this is what bounds a status answer.
ID_KEY_ROTATIONS_MAX = 128
# The canonical status answer, in the registry and in every client. A chain of
# ID_CHAIN_MAX_DEPTH identities, each rotated to the bound, measured 726,719.
ID_STATUS_MAX_BYTES = 1048576
ID_CHAIN_MAX_BYTES = 6144
ID_CHAIN_HEADER_MAX_BYTES = 8192
_FIELDS = frozenset(
    {"v", "type", "id", "domain", "parent", "kind", "issuer_key", "issued_at"}
)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_BASE58 = re.compile(r"[1-9A-HJ-NP-Za-km-z]+")
_STATUS_FRESH_SECONDS = 60


class IDCertificateError(ValueError):
    """A contract refusal; ``code`` is stable, prose is diagnostic only."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _canonical(value: Any) -> bytes:
    def check(node: Any) -> None:
        if node is None or type(node) in (bool, int):
            return
        if type(node) is str:
            node.encode("utf-8", errors="strict")
        elif type(node) is list:
            for item in node:
                check(item)
        elif type(node) is dict and all(type(key) is str for key in node):
            for key, item in node.items():
                key.encode("utf-8", errors="strict")
                check(item)
        else:
            raise IDCertificateError("invalid_shape")

    try:
        check(value)
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except (UnicodeError, RecursionError) as exc:
        raise IDCertificateError("invalid_json") from exc
    except ValueError as exc:
        raise IDCertificateError("invalid_shape") from exc


def id_certificate_signing_bytes(certificate: dict[str, Any]) -> bytes:
    """Compute canonical bytes, including for negative shape-test fixtures.

    This low-level operation does not validate or confer certificate authority.
    """
    return ID_CERTIFICATE_PREFIX + _canonical(certificate)


def id_certificate_id(certificate: dict[str, Any]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(id_certificate_signing_bytes(certificate)).hexdigest()
    )


def _domain(value: Any) -> None:
    if (
        not isinstance(value, str)
        or len(value) > 253
        or not all(_LABEL.fullmatch(label) for label in value.split("."))
    ):
        raise IDCertificateError("invalid_domain")


def key_response_id_tree(response: dict[str, Any]) -> dict[str, Any]:
    """Parse enrollment location, without granting identity or current authority.

    The input is an otherwise valid key-resolution object. Unknown means the
    field is absent; malformed present evidence must never become legacy.
    """
    result = {"state": "malformed", "domain": None}
    if not isinstance(response, dict):
        return result
    if "id_tree" not in response:
        return {"state": "unknown", "domain": None}
    tree = response["id_tree"]
    if not isinstance(tree, dict) or type(tree.get("enrolled")) is not bool:
        return result
    if tree["enrolled"] is False:
        return (
            {"state": "not_enrolled", "domain": None}
            if set(tree) == {"enrolled"}
            else result
        )
    if set(tree) != {"enrolled", "domain"}:
        return result
    try:
        _domain(tree["domain"])
    except IDCertificateError:
        return result
    return {"state": "enrolled", "domain": tree["domain"]}


def _id(value: Any, *, key_only: bool = False) -> None:
    try:
        if not isinstance(value, str):
            raise ValueError("not text")
        if value.startswith("did:key:"):
            # Decoding refuses non-canonical and non-prime-order keys.
            public_key_from_did(value)
        elif not key_only and value.startswith("did:aw:"):
            if not _BASE58.fullmatch(value[7:]) or validate_stable_id(value) != value:
                raise ValueError("noncanonical stable id")
        else:
            raise ValueError("wrong ID kind")
    except (TypeError, ValueError) as exc:
        raise IDCertificateError("invalid_shape") from exc


def _shape(signed: Any) -> dict[str, Any]:
    if type(signed) is not dict or set(signed) != {"certificate", "signature"}:
        raise IDCertificateError("invalid_shape")
    c = signed["certificate"]
    if type(c) is not dict or set(c) != _FIELDS:
        raise IDCertificateError("invalid_shape")
    if type(c["v"]) is not int or c["v"] != 1 or c["type"] != "aweb.id-certificate":
        raise IDCertificateError("invalid_shape")
    if c["kind"] not in ("human", "agent"):
        raise IDCertificateError("invalid_kind")
    _id(c["id"])
    if c["kind"] == "human" and not c["id"].startswith("did:aw:"):
        raise IDCertificateError("invalid_shape")
    _domain(c["domain"])
    parent = c["parent"]
    if type(parent) is not dict or set(parent) != {"kind", "id"}:
        raise IDCertificateError("invalid_shape")
    if parent["kind"] == "identity":
        _id(parent["id"])
    elif parent["kind"] == "namespace":
        _domain(parent["id"])
        if parent["id"] != c["domain"]:
            raise IDCertificateError("domain_mismatch")
    else:
        raise IDCertificateError("invalid_shape")
    _id(c["issuer_key"], key_only=True)
    try:
        parse_utc_seconds(c["issued_at"])
    except ValueError as exc:
        raise IDCertificateError("invalid_shape") from exc
    return c


def _decode_b64(value: Any) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise IDCertificateError("invalid_encoding")
    try:
        decoded = decode_base64(value, profile=Base64Profile.CANONICAL_URL)
    except (ValueError, binascii.Error) as exc:
        raise IDCertificateError("invalid_encoding") from exc
    return decoded


def strict_did_key(did_key: str) -> bool:
    """Whether a canonical did:key meets the ID family's strict point profile.

    This predicate establishes no key ownership, issuance or current authority.
    It is did:key decoding itself (awid.did.public_key_from_did), which every
    released Python decoder shares.
    """
    try:
        _id(did_key, key_only=True)
    except IDCertificateError:
        return False
    return True


def verify_ed25519(did_key: str, message: bytes, signature: bytes) -> None:
    """Verify exact bytes with the ID family's strict Ed25519 profile.

    Raises IDCertificateError with invalid_shape for the key or message type,
    or invalid_signature for malformed/incorrect raw signature bytes. No I/O
    or identity/issuer authority decision is performed.
    """
    _id(did_key, key_only=True)
    if not isinstance(message, bytes):
        raise IDCertificateError("invalid_shape")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise IDCertificateError("invalid_signature")
    try:
        verify_bytes(
            key=public_key_from_did(did_key),
            payload=message,
            signature=signature,
            profile=Ed25519Profile.ID_CERTIFICATE,
        )
    except (BadSignatureError, ValueError, TypeError) as exc:
        raise IDCertificateError("invalid_signature") from exc


def verify_id_certificate(signed: dict[str, Any], *, issuer_key: str) -> None:
    """Check shape and signature with an independently selected issuer key."""
    c = _shape(signed)
    signature = _decode_b64(signed["signature"])
    if len(signature) != 64:
        raise IDCertificateError("invalid_encoding")
    if c["issuer_key"] != issuer_key:
        raise IDCertificateError("invalid_signature")
    verify_ed25519(issuer_key, id_certificate_signing_bytes(c), signature)


def validate_id_certificate(certificate: dict[str, Any]) -> None:
    """Validate an unsigned certificate's shape, without asserting authority."""
    _shape({"certificate": certificate, "signature": ""})


async def sign_id_certificate(
    certificate: dict[str, Any],
    *,
    signer: Callable[[bytes], tuple[str, bytes] | Awaitable[tuple[str, bytes]]],
) -> dict[str, Any]:
    """Sign one shaped certificate through a custody-owning callback.

    Shape is checked before the callback, which is invoked/resolved once. Its
    answer must name issuer_key and pass the shared strict signature verifier.
    Malformed answers raise IDCertificateError('invalid_signature'); callback
    exceptions propagate. This does no I/O and grants no issuance authority:
    the custody owner must check the intended operation and current authority
    before decrypting/signing. Pending human keys cannot issue certificates.
    """
    # Isolate nested caller data across an await, so the returned artifact is
    # exactly the certificate whose immutable bytes went to the signer.
    snapshot = json.loads(_canonical(certificate))
    validate_id_certificate(snapshot)
    signature = await _signature_by(
        signer, id_certificate_signing_bytes(snapshot), snapshot["issuer_key"]
    )
    return {
        "certificate": snapshot,
        "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
    }


async def _signature_by(
    signer: Callable[[bytes], tuple[str, bytes] | Awaitable[tuple[str, bytes]]],
    payload: bytes,
    key: str,
) -> bytes:
    """The callback's signature over ``payload``, invoked/resolved once.

    Its answer must name ``key`` and pass the shared strict signature
    verifier; a malformed answer raises IDCertificateError('invalid_signature').
    """
    answer = signer(payload)
    if inspect.isawaitable(answer):
        answer = await answer
    if (
        type(answer) is not tuple
        or len(answer) != 2
        or type(answer[0]) is not str
        or answer[0] != key
    ):
        raise IDCertificateError("invalid_signature")
    _, signature = answer
    verify_ed25519(key, payload, signature)
    return signature


def _bundle_shape(bundle: Any) -> None:
    if type(bundle) is not dict or set(bundle) != {"v", "type", "certificates"}:
        raise IDCertificateError("invalid_shape")
    if (
        type(bundle["v"]) is not int
        or bundle["v"] != 1
        or bundle["type"] != "aweb.id-chain"
    ):
        raise IDCertificateError("invalid_shape")
    certs = bundle["certificates"]
    if type(certs) is not list or not certs:
        raise IDCertificateError("invalid_shape")
    if len(certs) > ID_CHAIN_MAX_DEPTH:
        raise IDCertificateError("depth_exceeded")
    for signed in certs:
        c = _shape(signed)
        verify_id_certificate(signed, issuer_key=c["issuer_key"])


def encode_id_chain_header(bundle: dict[str, Any]) -> str:
    raw = _canonical(bundle)
    if len(raw) > ID_CHAIN_MAX_BYTES:
        raise IDCertificateError("bundle_too_large")
    _bundle_shape(bundle)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_id_chain_header(value: str) -> dict[str, Any]:
    if not isinstance(value, str):
        raise IDCertificateError("invalid_encoding")
    if len(value) > ID_CHAIN_HEADER_MAX_BYTES:
        raise IDCertificateError("bundle_too_large")
    raw = _decode_b64(value)
    if len(raw) > ID_CHAIN_MAX_BYTES:
        raise IDCertificateError("bundle_too_large")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in items:
            if key in result:
                raise IDCertificateError("invalid_json")
            result[key] = item
        return result

    def reject_number(_: str) -> Any:
        raise IDCertificateError("invalid_shape")

    try:
        bundle = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise IDCertificateError("invalid_json") from exc
    except IDCertificateError:
        raise
    except ValueError as exc:
        # json's integer digit limit is a shape refusal, not an uncoded error.
        raise IDCertificateError("invalid_shape") from exc
    if _canonical(bundle) != raw:
        raise IDCertificateError("noncanonical_json")
    _bundle_shape(bundle)
    return bundle


# Evidence is trusted host input, never an agent's request body.


@dataclass(frozen=True)
class IDChainEvidence:
    status: dict[str, Any]
    namespace_authority: dict[str, Any]
    age_seconds: float | None
    # The registry origin that answered the status. It is provenance, not
    # authority: the verifier still requires the namespace authority and the
    # status to agree. None when the answering origin is not known.
    registry_origin: str | None = field(default=None, compare=False)


def status_cache_mode(age_seconds: float | None) -> str:
    """Fresh through 60 seconds at acquisition; expired evidence is unavailable."""
    if type(age_seconds) not in (int, float) or age_seconds < 0:
        return "unavailable"
    if type(age_seconds) is float and not math.isfinite(age_seconds):
        return "unavailable"
    return "fresh" if age_seconds <= _STATUS_FRESH_SECONDS else "unavailable"


def status_request(
    bundle: dict[str, Any] | None, subject: dict[str, Any], *, domain: str | None = None
) -> dict[str, Any] | None:
    """Omitted local proof creates no registry dependency; domain is private."""
    if bundle is None:
        if subject["id"].startswith("did:key:"):
            return None
        if domain is None:
            raise IDCertificateError("evidence_unavailable")
        _domain(domain)
        return {"v": 1, "domain": domain, "ids": [subject["id"]]}
    if len(_canonical(bundle)) > ID_CHAIN_MAX_BYTES:
        raise IDCertificateError("bundle_too_large")
    _bundle_shape(bundle)
    selected = bundle["certificates"][0]["certificate"]["domain"]
    if domain is not None and selected != domain:
        raise IDCertificateError("domain_mismatch")
    return {
        "v": 1,
        "domain": selected,
        "ids": list(
            dict.fromkeys(
                s["certificate"]["id"]
                for s in bundle["certificates"]
                if s["certificate"]["id"].startswith("did:aw:")
            )
        ),
    }


def request_disposition(
    result: dict[str, Any],
    *,
    subject: dict[str, Any],
    original_auth_passed: bool,
    human_required: bool = False,
) -> str:
    if not original_auth_passed:
        return "refuse"
    if human_required:
        return (
            "continue"
            if result["outcome"] == "nearest_human" and result["identity_valid"] is True
            else "refuse"
        )
    if result["identity_valid"] is True or result["reason"] in (
        "legacy_no_chain",
        "unregistered_identity",
    ):
        return "continue"
    if subject["id"].startswith("did:key:") and result["reason"] in (
        "stale_issuer_key",
        "status_expired",
        "evidence_unavailable",
    ):
        return "continue"
    return "refuse"


def _fields(value: Any, fields: str) -> None:
    if type(value) is not dict or set(value) != set(fields.split()):
        raise IDCertificateError("evidence_unavailable")


def _sequence(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 2**53 - 1:
        raise IDCertificateError("evidence_unavailable")
    return value


def _witness(value: Any) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z", value
    ):
        raise IDCertificateError("evidence_unavailable")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IDCertificateError("evidence_unavailable") from exc


def namespace_authority_valid(
    domain: str,
    authority: dict[str, Any],
    controller_key: str,
    delegation: dict[str, Any] | None = None,
) -> bool:
    """Bind a namespace controller to independently discovered DNS authority.

    An inherited TXT selects the delegate; its parent-authorized child record
    grants child authority. A found exact record always takes precedence.
    """
    try:
        _fields(authority, "domain dns_name inherited controller_key")
        _domain(domain)
        _id(controller_key, key_only=True)
        if authority["domain"] != domain:
            return False
        if authority["inherited"] is False:
            return (
                authority["dns_name"] == "_awid." + domain
                and authority["controller_key"] == controller_key
            )
        if authority["inherited"] is not True:
            return False
        _fields(delegation, "parent_domain parent_controller_key controller_key")
        parent = delegation["parent_domain"]
        _domain(parent)
        _id(delegation["parent_controller_key"], key_only=True)
        return (
            domain.endswith("." + parent)
            and authority["dns_name"] == "_awid." + parent
            and authority["controller_key"] == delegation["parent_controller_key"]
            and delegation["controller_key"] == controller_key
        )
    except (IDCertificateError, ValueError, TypeError, KeyError):
        return False


def validated_namespace_epochs(namespace: Any, now: datetime) -> list[dict[str, Any]]:
    """The status answer's namespace epoch history, in sequence order.

    The namespace object holds exactly ``epochs`` and, when present,
    ``delegation``. Sequences run 1..n, the first epoch is ``replaced``, each
    successor follows its retired predecessor (a ``rotated`` one at the same
    witness time), no witness is later than ``now``, and only the last epoch
    is open. Raises ``IDCertificateError("evidence_unavailable")`` otherwise
    (docs/id-certificates.md "Namespace epochs").
    """
    _fields(
        namespace,
        "epochs delegation" if "delegation" in namespace else "epochs",
    )
    epochs = namespace["epochs"]
    if type(epochs) is not list or not epochs:
        raise IDCertificateError("evidence_unavailable")
    for n, e in enumerate(epochs):
        _fields(e, "seq did_key registered_at retired_at continuity")
        if _sequence(e["seq"]) != n + 1 or e["continuity"] not in (
            "rotated",
            "replaced",
        ):
            raise IDCertificateError("evidence_unavailable")
        _id(e["did_key"], key_only=True)
        start = _witness(e["registered_at"])
        end = _witness(e["retired_at"]) if e["retired_at"] is not None else None
        if start > now or (end is not None and (end < start or end > now)):
            raise IDCertificateError("evidence_unavailable")
        if n == 0 and e["continuity"] != "replaced":
            raise IDCertificateError("evidence_unavailable")
        if n:
            prev = epochs[n - 1]
            if prev["retired_at"] is None or _witness(prev["retired_at"]) > start:
                raise IDCertificateError("evidence_unavailable")
            if (
                e["continuity"] == "rotated"
                and prev["retired_at"] != e["registered_at"]
            ):
                raise IDCertificateError("evidence_unavailable")
    if epochs[-1]["retired_at"] is not None:
        raise IDCertificateError("evidence_unavailable")
    return epochs


@dataclass(frozen=True)
class NamespaceEpoch:
    """One witnessed namespace controller epoch, exactly as served."""

    seq: int
    did_key: str
    registered_at: str
    retired_at: str | None
    continuity: str


class NamespaceEpochsError(Exception):
    """A namespace-only status read that yields no snapshot.

    ``code`` is ``evidence_unavailable`` when the registry answered 503
    (it could not give coherent evidence now), and ``evidence_malformed``
    when it answered with evidence that is not a valid namespace-only
    snapshot of the requested domain.
    """

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class NamespaceEpochSnapshot:
    """A validated namespace-only status snapshot.

    It is evidence for a consumer to bind (controller, delegation, DNS, pin
    and freshness); it grants no authority by itself. ``acquired_monotonic_ns``
    is the local monotonic clock read before the request was sent, so
    ``age_seconds`` never reads younger than the evidence is.
    """

    domain: str
    observed_at: str
    epochs: tuple[NamespaceEpoch, ...]
    delegation: dict[str, str] | None
    acquired_monotonic_ns: int

    @property
    def open_epoch(self) -> NamespaceEpoch:
        return self.epochs[-1]

    def age_seconds(self) -> int:
        """Whole seconds since acquisition began, rounded up."""
        return -(-(time.monotonic_ns() - self.acquired_monotonic_ns) // 1_000_000_000)


def namespace_epoch_request(domain: str) -> dict[str, Any]:
    """The namespace-only status request ``{v: 1, domain, ids: []}``.

    ``domain`` must already be canonical (lowercase labels, no trailing dot);
    anything else raises ``ValueError`` before any read.
    """
    try:
        _domain(domain)
    except IDCertificateError as exc:
        raise ValueError(f"{domain!r} is not a canonical domain") from exc
    return {"v": 1, "domain": domain, "ids": []}


def decode_namespace_epoch_snapshot(
    status: Any, domain: str, *, acquired_monotonic_ns: int
) -> NamespaceEpochSnapshot:
    """Decode the answer to ``{v: 1, domain, ids: []}`` for ``domain``.

    Raises ``NamespaceEpochsError("evidence_malformed")`` for anything but a
    complete, consistent namespace-only snapshot of exactly that domain.
    """
    try:
        _fields(status, "v domain observed_at namespace identities missing")
        if type(status["v"]) is not int or status["v"] != 1:
            raise IDCertificateError("evidence_unavailable")
        if (
            status["domain"] != domain
            or status["identities"] != []
            or status["missing"] != []
        ):
            raise IDCertificateError("evidence_unavailable")
        epochs = validated_namespace_epochs(
            status["namespace"], _witness(status["observed_at"])
        )
        # An omitted delegation is the valid no-delegation answer; a present
        # one, including null, must be the closed witness object.
        delegation = None
        if "delegation" in status["namespace"]:
            delegation = status["namespace"]["delegation"]
            _fields(delegation, "parent_domain parent_controller_key controller_key")
            _domain(delegation["parent_domain"])
            _id(delegation["parent_controller_key"], key_only=True)
            _id(delegation["controller_key"], key_only=True)
            delegation = dict(delegation)
        return NamespaceEpochSnapshot(
            domain=domain,
            observed_at=status["observed_at"],
            epochs=tuple(NamespaceEpoch(**e) for e in epochs),
            delegation=delegation,
            acquired_monotonic_ns=acquired_monotonic_ns,
        )
    except (
        IDCertificateError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
    ) as exc:
        raise NamespaceEpochsError(
            "evidence_malformed",
            f"the namespace status answer for {domain} is not a valid snapshot",
        ) from exc


# The key histories this process has verified, each as the digest of its ID and
# of exactly the entries verified, signatures included; latest last. The entries
# alone decide the answer, so one that verified always does. Only a success is
# kept. In this process and not in Redis: a verdict there would let whoever
# writes to Redis vouch for a history.
_VERIFIED_KEY_HISTORIES: OrderedDict[bytes, None] = OrderedDict()
_VERIFIED_KEY_HISTORIES_MAX = 4096
_VERIFIED_KEY_HISTORIES_LOCK = threading.Lock()


def _verify_key_history(did_aw: str, entries: list[dict[str, Any]]) -> None:
    """The signatures and links of ``did_aw``'s whole key history.

    Released DID-log verification: timestamps prove continuity, never admission
    or an issuer key-version time window.
    """
    digest = hashlib.sha256(_canonical([did_aw, entries])).digest()
    with _VERIFIED_KEY_HISTORIES_LOCK:
        if digest in _VERIFIED_KEY_HISTORIES:
            _VERIFIED_KEY_HISTORIES.move_to_end(digest)
            return
    verify_identity_log(
        did_aw=did_aw,
        entries=entries,
        expected_current_did_key=entries[-1]["new_did_key"],
    )
    with _VERIFIED_KEY_HISTORIES_LOCK:
        _VERIFIED_KEY_HISTORIES[digest] = None
        if len(_VERIFIED_KEY_HISTORIES) > _VERIFIED_KEY_HISTORIES_MAX:
            _VERIFIED_KEY_HISTORIES.popitem(last=False)


class _IDStatus:
    def __init__(self, evidence: IDChainEvidence, domain: str):
        s, authority = evidence.status, evidence.namespace_authority
        try:
            if len(_canonical(s)) > ID_STATUS_MAX_BYTES:
                raise IDCertificateError("evidence_unavailable")
            _fields(s, "v domain observed_at namespace identities missing")
            if type(s["v"]) is not int or s["v"] != 1 or s["domain"] != domain:
                raise IDCertificateError("evidence_unavailable")
            self.now = _witness(s["observed_at"])
            self.epochs = validated_namespace_epochs(s["namespace"], self.now)
            if not namespace_authority_valid(
                domain,
                authority,
                self.epochs[-1]["did_key"],
                s["namespace"].get("delegation"),
            ):
                raise IDCertificateError("evidence_unavailable")
            self.cutoff = max(
                _witness(e["registered_at"])
                for e in self.epochs
                if e["continuity"] == "replaced"
            )
            self.identities: dict[str, dict[str, Any]] = {}
            if type(s["identities"]) is not list or type(s["missing"]) is not list:
                raise IDCertificateError("evidence_unavailable")
            for row in s["identities"]:
                _fields(
                    row,
                    "id current_certificate_id current_key_seq key_history certificates revocation",
                )
                _id(row["id"])
                if not row["id"].startswith("did:aw:") or row["id"] in self.identities:
                    raise IDCertificateError("evidence_unavailable")
                if type(row["key_history"]) is not list or not row["key_history"]:
                    raise IDCertificateError("evidence_unavailable")
                entries = []
                for w in row["key_history"]:
                    _fields(w, "entry registered_at")
                    _witness(w["registered_at"])
                    _fields(
                        w["entry"],
                        "seq operation previous_did_key new_did_key prev_entry_hash entry_hash state_hash authorized_by signature timestamp",
                    )
                    _id(w["entry"]["new_did_key"], key_only=True)
                    _id(w["entry"]["authorized_by"], key_only=True)
                    entries.append(w["entry"])
                if _sequence(row["current_key_seq"]) != len(entries):
                    raise IDCertificateError("evidence_unavailable")
                _verify_key_history(row["id"], entries)
                if type(row["certificates"]) is not list or not row["certificates"]:
                    raise IDCertificateError("evidence_unavailable")
                digests = set()
                for n, rev in enumerate(row["certificates"]):
                    _fields(rev, "signed registered_at superseded_at issuer_key_seq")
                    c = _shape(rev["signed"])
                    verify_id_certificate(rev["signed"], issuer_key=c["issuer_key"])
                    if c["id"] != row["id"] or c["domain"] != domain:
                        raise IDCertificateError("evidence_unavailable")
                    digest = id_certificate_id(c)
                    if digest in digests:
                        raise IDCertificateError("evidence_unavailable")
                    digests.add(digest)
                    start = _witness(rev["registered_at"])
                    end = (
                        _witness(rev["superseded_at"])
                        if rev["superseded_at"] is not None
                        else None
                    )
                    if start > self.now or (
                        end is not None and (end <= start or end > self.now)
                    ):
                        raise IDCertificateError("evidence_unavailable")
                    if (
                        n
                        and row["certificates"][n - 1]["superseded_at"]
                        != rev["registered_at"]
                    ):
                        raise IDCertificateError("evidence_unavailable")
                    _sequence(rev["issuer_key_seq"])
                if row["certificates"][-1]["superseded_at"] is not None or row[
                    "current_certificate_id"
                ] != id_certificate_id(
                    row["certificates"][-1]["signed"]["certificate"]
                ):
                    raise IDCertificateError("evidence_unavailable")
                if row["revocation"] is not None:
                    _fields(row["revocation"], "revoked_at effective_from")
                    at, effective = (
                        _witness(row["revocation"]["revoked_at"]),
                        _witness(row["revocation"]["effective_from"]),
                    )
                    if at > self.now or effective > at:
                        raise IDCertificateError("evidence_unavailable")
                self.identities[row["id"]] = row
            self.missing = set()
            for missing in s["missing"]:
                _id(missing)
                if (
                    not missing.startswith("did:aw:")
                    or missing in self.identities
                    or missing in self.missing
                ):
                    raise IDCertificateError("evidence_unavailable")
                self.missing.add(missing)
            for row in self.identities.values():
                for revision in row["certificates"]:
                    c = revision["signed"]["certificate"]
                    if c["parent"]["kind"] == "namespace":
                        epoch = self.epoch(revision["issuer_key_seq"])
                        at = _witness(revision["registered_at"])
                        if at < _witness(epoch["registered_at"]) or (
                            epoch["retired_at"] is not None
                            and at >= _witness(epoch["retired_at"])
                        ):
                            raise IDCertificateError("evidence_unavailable")
                        if c["issuer_key"] != epoch["did_key"]:
                            raise IDCertificateError("evidence_unavailable")
                    elif c["parent"]["id"] in self.identities:
                        parent_keys = self.identities[c["parent"]["id"]]["key_history"]
                        seq = revision["issuer_key_seq"]
                        if (
                            seq > len(parent_keys)
                            or c["issuer_key"]
                            != parent_keys[seq - 1]["entry"]["new_did_key"]
                        ):
                            raise IDCertificateError("evidence_unavailable")
        except (
            IDCertificateError,
            FederationAuthorityError,
            ValueError,
            TypeError,
            KeyError,
            RecursionError,
        ) as exc:
            raise IDCertificateError("evidence_unavailable") from exc

    def epoch(self, seq: int) -> dict[str, Any]:
        if not 1 <= seq <= len(self.epochs):
            raise IDCertificateError("evidence_unavailable")
        return self.epochs[seq - 1]

    def row(self, identity: str) -> dict[str, Any]:
        if identity in self.missing:
            raise IDCertificateError("unregistered_identity")
        if identity not in self.identities:
            raise IDCertificateError("evidence_unavailable")
        return self.identities[identity]

    def revision(self, identity: str, at: datetime) -> dict[str, Any]:
        found = [
            r
            for r in self.row(identity)["certificates"]
            if _witness(r["registered_at"]) <= at
            and (r["superseded_at"] is None or at < _witness(r["superseded_at"]))
        ]
        if len(found) != 1:
            raise IDCertificateError("evidence_unavailable")
        return found[0]

    def current_key(self, identity: str) -> str:
        return (
            identity
            if identity.startswith("did:key:")
            else self.row(identity)["key_history"][-1]["entry"]["new_did_key"]
        )

    def issuer(self, c: dict[str, Any], revision: dict[str, Any] | None) -> str:
        parent = c["parent"]
        if parent["kind"] == "namespace":
            return (
                self.epoch(revision["issuer_key_seq"])["did_key"]
                if revision
                else self.epochs[-1]["did_key"]
            )
        if revision:
            if parent["id"].startswith("did:key:"):
                raise IDCertificateError("unregistered_parent")
            keys = self.row(parent["id"])["key_history"]
            seq = revision["issuer_key_seq"]
            if not 1 <= seq <= len(keys):
                raise IDCertificateError("evidence_unavailable")
            return keys[seq - 1]["entry"]["new_did_key"]
        return self.current_key(parent["id"])


def _chain_structure(certs: list[dict[str, Any]]) -> None:
    ids = [s["certificate"]["id"] for s in certs]
    if len(ids) != len(set(ids)):
        raise IDCertificateError("duplicate_id")
    by = {s["certificate"]["id"]: s["certificate"] for s in certs}
    for identity in by:
        seen = set()
        while identity in by:
            if identity in seen:
                raise IDCertificateError("cycle")
            seen.add(identity)
            parent = by[identity]["parent"]
            identity = parent["id"] if parent["kind"] == "identity" else None
    domain = certs[0]["certificate"]["domain"]
    for n, signed in enumerate(certs):
        c = signed["certificate"]
        if c["domain"] != domain:
            raise IDCertificateError("domain_mismatch")
        if n == 0:
            if c["parent"] != {"kind": "namespace", "id": domain}:
                raise IDCertificateError("missing_parent")
        else:
            p = certs[n - 1]["certificate"]
            if c["parent"] != {"kind": "identity", "id": p["id"]}:
                raise IDCertificateError("missing_parent")
            if c["kind"] == "human" and p["kind"] != "human":
                raise IDCertificateError("human_issuer_is_agent")


# The evidence could not be read, or is too old to use: ask again.
_UNAVAILABLE_REASONS = ("status_expired", "evidence_unavailable")


def _refuse_revoked(certificate: dict[str, Any]) -> None:
    raise IDCertificateError("revoked")


def _walk_id_chain(
    bundle: dict[str, Any] | None,
    subject: dict[str, Any],
    evidence: IDChainEvidence | None,
    domain: str | None,
    *,
    on_revoked: Callable[[dict[str, Any]], None] = _refuse_revoked,
) -> tuple[str, str | None]:
    """Verify every link from the subject up; its kind and nearest human.

    ``on_revoked`` is given the certificate of each link revoked at the time the
    walk asks about. It raises to end the walk there, as authority does.
    """
    plan = status_request(bundle, subject, domain=domain)
    if plan is None:
        raise IDCertificateError("legacy_no_chain")
    domain = plan["domain"]
    certs = bundle["certificates"] if bundle is not None else None
    if certs is not None:
        if len(_canonical(bundle)) > ID_CHAIN_MAX_BYTES:
            raise IDCertificateError("bundle_too_large")
        _chain_structure(certs)
        if certs[-1]["certificate"]["id"] != subject["id"]:
            raise IDCertificateError("subject_mismatch")
    if (
        subject.get("team_member_did_key") not in (None, "")
        and subject["team_member_did_key"] != subject["did_key"]
    ):
        raise IDCertificateError("subject_mismatch")
    if (
        subject.get("team_member_did_aw") not in (None, "")
        and subject["team_member_did_aw"] != subject["id"]
    ):
        raise IDCertificateError("subject_mismatch")
    if subject["id"].startswith("did:key:") and subject["id"] != subject["did_key"]:
        raise IDCertificateError("subject_mismatch")
    if evidence is None:
        raise IDCertificateError("evidence_unavailable")
    if status_cache_mode(evidence.age_seconds) == "unavailable":
        age = evidence.age_seconds
        expired = (
            type(age) is int or type(age) is float and math.isfinite(age)
        ) and age > _STATUS_FRESH_SECONDS
        raise IDCertificateError(
            "status_expired" if expired else "evidence_unavailable"
        )
    status = _IDStatus(evidence, domain)
    if (
        subject["id"].startswith("did:aw:")
        and status.current_key(subject["id"]) != subject["did_key"]
    ):
        raise IDCertificateError("subject_mismatch")
    if certs is None:
        certs = []
        identity = subject["id"]
        seen = set()
        while True:
            if identity in seen:
                raise IDCertificateError("cycle")
            if len(certs) >= ID_CHAIN_MAX_DEPTH:
                raise IDCertificateError("depth_exceeded")
            seen.add(identity)
            signed = status.revision(identity, status.now)["signed"]
            certs.insert(0, signed)
            if signed["certificate"]["parent"]["kind"] == "namespace":
                break
            identity = signed["certificate"]["parent"]["id"]
        _chain_structure(certs)
    by = {s["certificate"]["id"]: s for s in certs}
    for signed in certs:
        c = signed["certificate"]
        if c["id"].startswith("did:aw:") and status.row(c["id"])[
            "current_certificate_id"
        ] != id_certificate_id(c):
            raise IDCertificateError("superseded_certificate")
    for signed in certs:
        c = signed["certificate"]
        revision = (
            status.revision(c["id"], status.now)
            if c["id"].startswith("did:aw:")
            else None
        )
        issuer = status.issuer(c, revision)
        if c["issuer_key"] != issuer:
            raise IDCertificateError("stale_issuer_key")
        verify_id_certificate(signed, issuer_key=issuer)

    def evaluate(identity: str, at: datetime, path: frozenset[str]) -> str | None:
        if identity in path:
            raise IDCertificateError("cycle")
        if len(path) >= ID_CHAIN_MAX_DEPTH:
            raise IDCertificateError("depth_exceeded")
        revision = (
            status.revision(identity, at) if identity.startswith("did:aw:") else None
        )
        signed = revision["signed"] if revision else by.get(identity)
        if signed is None:
            raise IDCertificateError("evidence_unavailable")
        c = signed["certificate"]
        if c["domain"] != domain:
            raise IDCertificateError("domain_mismatch")
        if revision:
            if _witness(revision["registered_at"]) < status.cutoff:
                raise IDCertificateError("root_replaced")
            revocation = status.row(identity)["revocation"]
            if revocation and _witness(revocation["effective_from"]) <= at:
                on_revoked(c)
        issuer = status.issuer(c, revision)
        if issuer != c["issuer_key"]:
            raise IDCertificateError("stale_issuer_key")
        verify_id_certificate(signed, issuer_key=issuer)
        parent = c["parent"]
        human = None
        if parent["kind"] == "identity":
            parent_at = (
                _witness(revision["registered_at"])
                if c["kind"] == "human" and revision
                else at
            )
            p = (
                status.revision(parent["id"], parent_at)["signed"]
                if parent["id"].startswith("did:aw:")
                else by.get(parent["id"])
            )
            if p is None:
                raise IDCertificateError("evidence_unavailable")
            if c["kind"] == "human" and p["certificate"]["kind"] != "human":
                raise IDCertificateError("human_issuer_is_agent")
            human = evaluate(parent["id"], parent_at, path | {identity})
        return identity if c["kind"] == "human" else human

    human = evaluate(subject["id"], status.now, frozenset())
    return certs[-1]["certificate"]["kind"], human


@dataclass(frozen=True)
class RegisteredIdentity:
    """The nearest registered identity in a member's verified chain.

    docs/awid-sot.md, "Member standing statements": the ID statement attests
    this identity's exact certificate and key. ``certificate_sha256`` is the
    lowercase SHA-256 hex of the complete signed ID certificate's canonical
    JSON, including its signature; ``did_key`` is its current verified key.
    """

    id: str
    certificate_sha256: str
    did_key: str


def nearest_registered_identity(
    bundle: dict[str, Any] | None,
    *,
    subject: dict[str, Any],
    evidence: IDChainEvidence | None,
    domain: str | None = None,
) -> RegisteredIdentity | None:
    """The member itself when registered, else its nearest registered ancestor.

    Pass exactly the inputs verify_id_chain verified: the certificate and key
    come from that evidence. A local seat's nearest registered identity is
    its machine. None when the chain has no registered identity or the
    evidence cannot name it.
    """
    try:
        plan = status_request(bundle, subject, domain=domain)
        if plan is None or evidence is None:
            return None
        status = _IDStatus(evidence, plan["domain"])
        ids = (
            [signed["certificate"]["id"] for signed in bundle["certificates"]]
            if bundle is not None
            else [subject["id"]]
        )
        for identity in reversed(ids):
            if identity.startswith("did:aw:"):
                signed = status.revision(identity, status.now)["signed"]
                return RegisteredIdentity(
                    id=identity,
                    certificate_sha256=hashlib.sha256(_canonical(signed)).hexdigest(),
                    did_key=status.current_key(identity),
                )
    except IDCertificateError:
        return None
    return None


def verify_id_chain(
    bundle: dict[str, Any] | None,
    *,
    subject: dict[str, Any],
    evidence: IDChainEvidence | None,
    domain: str | None = None,
) -> dict[str, Any]:
    """Pure authority verification. Original auth and current roles stay separate."""
    try:
        kind, human = _walk_id_chain(bundle, subject, evidence, domain)
        return {
            "outcome": "nearest_human" if human else "no_human",
            "human_id": human,
            "identity_valid": True,
            "kind": kind,
            "reason": "verified",
        }
    except IDCertificateError as exc:
        reason = exc.code
        unavailable = reason in _UNAVAILABLE_REASONS
        return {
            "outcome": "unavailable" if unavailable else "unknown",
            "human_id": None,
            "identity_valid": None
            if unavailable or reason in ("legacy_no_chain", "unregistered_identity")
            else False,
            "kind": None,
            "reason": reason,
        }


async def check_id_chain(
    bundle: dict[str, Any] | None,
    *,
    subject: dict[str, Any],
    evidence: IDChainEvidence | None,
    domain: str | None = None,
) -> dict[str, Any]:
    """verify_id_chain, off the event loop: what a server calls with evidence.

    The first check of a long key history takes most of a second
    (docs/id-certificates.md §4), and one that fails is never remembered.
    """
    return await asyncio.to_thread(
        verify_id_chain, bundle, subject=subject, evidence=evidence, domain=domain
    )


@dataclass(frozen=True)
class AgentRemoval:
    """Whether a person may remove an agent, and what the answer rests on.

    ``outcome`` is ``allowed``, ``refused`` or ``unavailable``; only the last is
    worth asking again. ``ended_ids`` are the revoked links between the agent
    and the person, the agent first, for the caller to record with the removal.
    """

    outcome: str
    reason: str
    person_id: str | None = None
    ended_ids: tuple[str, ...] = ()


def person_may_remove_agent(
    person_id: str,
    bundle: dict[str, Any] | None,
    *,
    subject: dict[str, Any],
    evidence: IDChainEvidence | None,
    domain: str | None = None,
) -> AgentRemoval:
    """May this person remove this agent? It answers nothing else.

    Never use it to admit a request or to say who answers for a message: it
    says yes for an agent that may no longer act. A person who ended a lost
    computer must still be able to remove the agents under it, so the walk goes
    on past an agent that was revoked. Everything else holds as in
    verify_id_chain: every certificate is the registered one and verifies under
    its parent, and the person at the head is current in this same evidence.

    ``bundle`` is the chain the agent presented for itself with its own
    signature. A parent signs a child's certificate without the child, so a
    chain that anybody else presents does not show whose agent it is.
    """
    ended: list[str] = []

    def past_an_ended_agent(certificate: dict[str, Any]) -> None:
        # No human stands below an agent, so every agent here is below the person.
        if certificate["kind"] != "agent":
            _refuse_revoked(certificate)
        ended.append(certificate["id"])

    try:
        kind, human = _walk_id_chain(
            bundle, subject, evidence, domain, on_revoked=past_an_ended_agent
        )
    except IDCertificateError as exc:
        unavailable = exc.code in _UNAVAILABLE_REASONS
        return AgentRemoval("unavailable" if unavailable else "refused", exc.code)
    if kind != "agent":
        return AgentRemoval("refused", "not_an_agent")
    if human is None or human != person_id:
        return AgentRemoval("refused", "not_the_persons_agent")
    return AgentRemoval("allowed", "verified", human, tuple(ended))
