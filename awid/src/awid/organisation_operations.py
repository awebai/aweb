"""The organisation's operation catalogue, edition 1.

Its one authority is docs/vectors/organisation-operations-v1.json; this package
ships a byte-identical copy as its resource data/organisation-operations-v1.json
(scripts/check_vector_provenance.py keeps the two equal). ``Operation`` is made
from that resource when this module is imported, under the member names its
consumers already use (``teams.rotate`` is ``Operation.TEAMS_ROTATE``), so no
second list of names is kept anywhere. A missing, malformed or changed resource
fails the import with OperationCatalogueUnavailable: nothing can then turn a
name into an Operation.

Converting a name with ``Operation(name)`` is the check that it is known: an
unknown name raises ValueError. The catalogue says which operations exist, not
who holds them, and it is not the signed organisation record's wire, whose
parser stays syntactic (awid.organisation_record).
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from importlib.resources import files

EDITION = 1
SHA256 = "64c7780e98f8f41ad62e1fa937c57bd709583cd354377dfabc9a78010f51af82"
RESOURCE = "organisation-operations-v1.json"

# The organisation record wire's operation syntax (awid.organisation_record),
# held here too so that the record parser never depends on this catalogue.
_NAME = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")


class OperationCatalogueUnavailable(Exception):
    """The operation catalogue could not be read as edition 1; no operation is known."""

    code = "operation_catalogue_unavailable"


def _refuse(reason: str) -> OperationCatalogueUnavailable:
    return OperationCatalogueUnavailable(
        f"{OperationCatalogueUnavailable.code}: {reason}"
    )


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len({key for key, _ in pairs}) != len(pairs):
        raise _refuse("duplicate member")
    return dict(pairs)


def _no_float(text: str) -> object:
    raise _refuse(f"non-integer number {text}")


def read_operations(data: bytes) -> tuple[str, ...]:
    """The operation names of catalogue ``data``, refused unless it is exactly this
    edition's bytes (``SHA256``)."""
    return _read_operations(data, sha256=SHA256)


def _read_operations(data: bytes, *, sha256: str) -> tuple[str, ...]:
    """The operation names of catalogue ``data``, refused unless its digest is ``sha256``
    and it is exactly the canonical edition-1 catalogue followed by one LF. ``sha256``
    other than SHA256 exists so that each structural guard can be shown on its own."""
    if hashlib.sha256(data).hexdigest() != sha256:
        raise _refuse("digest differs")
    try:
        text = data.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=_unique_members,
            parse_float=_no_float,
            parse_constant=_no_float,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _refuse(f"not JSON: {exc}") from exc
    if type(value) is not dict or set(value) != {"operations", "v"}:
        raise _refuse("members are not exactly operations and v")
    if type(value["v"]) is not int or value["v"] != EDITION:
        raise _refuse(f"edition is not {EDITION}")
    names = value["operations"]
    if type(names) is not list or not names:
        raise _refuse("operations is not a non-empty list")
    if not all(type(name) is str and _NAME.fullmatch(name) for name in names):
        raise _refuse("an operation name is not a dotted lower-case name")
    if names != sorted(set(names)):
        raise _refuse("operation names are not sorted and unique")
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    if text != canonical + "\n":
        raise _refuse("not the canonical bytes followed by one LF")
    if len({_member_name(name) for name in names}) != len(names):
        raise _refuse("two operations share a member name")
    return tuple(names)


def _member_name(operation: str) -> str:
    return operation.upper().replace(".", "_")


def _load() -> tuple[str, ...]:
    try:
        data = (files(__package__) / "data" / RESOURCE).read_bytes()
    except OSError as exc:
        raise _refuse(f"resource unreadable: {exc}") from exc
    return read_operations(data)


Operation = StrEnum(  # type: ignore[misc]
    "Operation",
    [(_member_name(name), name) for name in _load()],
    module=__name__,
    qualname="Operation",
)
Operation.__doc__ = (
    "The organisation's operations, one per instruction a holder can give."
)
