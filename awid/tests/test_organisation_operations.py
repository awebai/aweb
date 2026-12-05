"""The organisation's operation catalogue as awid ships it (awid.organisation_operations).

The packaged resource is byte-identical to the repository-root authority, the
public Operation enum is made from it, and every way the bytes can be wrong
refuses as operation_catalogue_unavailable. The digest guard and each decoder
guard are exercised apart: a mutated catalogue is read with its own digest, so
only the guard under test can refuse it.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from enum import StrEnum
from importlib.resources import files
from pathlib import Path

import pytest

from awid.organisation_operations import (
    EDITION,
    SHA256,
    Operation,
    OperationCatalogueUnavailable,
    _read_operations,
    read_operations,
)

AUTHORITY = (
    Path(__file__).resolve().parents[2]
    / "docs"
    / "vectors"
    / "organisation-operations-v1.json"
)

# The ten operations under the member names their consumers already use.
EXISTING_MEMBERS = {
    "AGENTS_CREATE": "agents.create",
    "TEAMS_CREATE": "teams.create",
    "TEAMS_DELETE": "teams.delete",
    "TEAMS_ROTATE": "teams.rotate",
    "TEAMS_VISIBILITY": "teams.visibility",
    "MEMBERS_ADMIT": "members.admit",
    "MEMBERS_REMOVE": "members.remove",
    "ADMINS_ADMIT": "admins.admit",
    "ADMINS_REMOVE": "admins.remove",
    "IDS_REVOKE": "ids.revoke",
}


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unavailable(data: bytes, *, sha256: str | None = None) -> None:
    with pytest.raises(OperationCatalogueUnavailable) as caught:
        _read_operations(data, sha256=_digest(data) if sha256 is None else sha256)
    assert caught.value.code == "operation_catalogue_unavailable"


def test_packaged_resource_is_the_root_authority_byte_for_byte():
    authority = AUTHORITY.read_bytes()
    packaged = (files("awid") / "data" / "organisation-operations-v1.json").read_bytes()

    assert packaged == authority
    assert len(authority) == 180 and authority.endswith(b"}\n")
    assert _digest(authority) == SHA256
    assert json.loads(authority)["v"] == EDITION == 1


def test_operation_is_the_catalogue_under_the_existing_member_names():
    assert issubclass(Operation, StrEnum)
    assert {member.name: member.value for member in Operation} == EXISTING_MEMBERS
    assert (
        sorted(member.value for member in Operation)
        == json.loads(AUTHORITY.read_bytes())["operations"]
    )
    assert read_operations(AUTHORITY.read_bytes()) == tuple(
        sorted(EXISTING_MEMBERS.values())
    )


def test_a_known_operation_converts_and_unknown_neighbours_refuse():
    assert Operation("teams.rotate") is Operation.TEAMS_ROTATE
    assert Operation.TEAMS_ROTATE == "teams.rotate"
    for unknown in ("teams.rotat", "people.invite", "org.apply", "TEAMS_ROTATE", ""):
        with pytest.raises(ValueError):
            Operation(unknown)


def test_the_digest_refuses_a_changed_name_set_the_decoder_would_accept():
    authority = AUTHORITY.read_bytes()
    names = json.loads(authority)["operations"]
    for changed in (sorted([*names, "people.invite"]), names[1:]):
        data = _canonical({"operations": changed, "v": 1})
        assert _read_operations(data, sha256=_digest(data))  # well-formed
        _unavailable(data, sha256=SHA256)
    _unavailable(authority + b" ", sha256=SHA256)


def test_the_public_reader_admits_only_the_pinned_edition():
    authority = AUTHORITY.read_bytes()
    assert read_operations(authority) == tuple(sorted(EXISTING_MEMBERS.values()))
    names = json.loads(authority)["operations"]
    for alternate in (
        sorted([*names, "people.invite"]),
        names[1:],
        ["a.b", "teams.rotate"],
    ):
        with pytest.raises(OperationCatalogueUnavailable):
            read_operations(_canonical({"operations": alternate, "v": 1}))
    # The digest is the edition's, never the caller's.
    assert list(inspect.signature(read_operations).parameters) == ["data"]


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode()


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"\n", id="only-lf"),
        pytest.param(b'{"operations":["teams.rotate"],"v":1}', id="no-lf"),
        pytest.param(b'{"operations":["teams.rotate"],"v":1}\n\n', id="two-lf"),
        pytest.param(b'{"operations":["teams.rotate"], "v":1}\n', id="not-canonical"),
        pytest.param(b'{"v":1,"operations":["teams.rotate"]}\n', id="unsorted-members"),
        pytest.param(b'{"operations":["teams.rotate"],"v":1}{}\n', id="trailing-data"),
        pytest.param(
            b'{"operations":["teams.rotate"],"v":1,"v":1}\n', id="duplicate-member"
        ),
        pytest.param(b'{"operations":["teams.rotate"],"v":2}\n', id="edition-2"),
        pytest.param(b'{"operations":["teams.rotate"],"v":1.0}\n', id="edition-float"),
        pytest.param(b'{"operations":["teams.rotate"],"v":true}\n', id="edition-bool"),
        pytest.param(b'{"operations":["teams.rotate"]}\n', id="no-edition"),
        pytest.param(b'{"v":1}\n', id="no-operations"),
        pytest.param(
            b'{"extra":0,"operations":["teams.rotate"],"v":1}\n', id="extra-member"
        ),
        pytest.param(b'{"operations":[],"v":1}\n', id="no-names"),
        pytest.param(b'{"operations":"teams.rotate","v":1}\n', id="names-not-list"),
        pytest.param(b'{"operations":[1],"v":1}\n', id="name-not-string"),
        pytest.param(
            b'{"operations":["teams.rotate","teams.create"],"v":1}\n',
            id="unsorted-names",
        ),
        pytest.param(
            b'{"operations":["teams.rotate","teams.rotate"],"v":1}\n',
            id="duplicate-name",
        ),
        pytest.param(b'{"operations":["teams"],"v":1}\n', id="name-without-dot"),
        pytest.param(b'{"operations":["Teams.rotate"],"v":1}\n', id="name-uppercase"),
        pytest.param(
            b'{"operations":["a.b_c","a_b.c"],"v":1}\n',
            id="names-sharing-a-member-name",
        ),
        pytest.param(b"[]\n", id="not-object"),
        pytest.param(b"\xff\n", id="not-utf8"),
    ],
)
def test_each_decoder_guard_refuses_on_its_own(data):
    _unavailable(data)


def test_one_well_formed_neighbour_is_accepted_by_the_same_reader():
    data = b'{"operations":["a.b","teams.rotate"],"v":1}\n'
    assert _read_operations(data, sha256=_digest(data)) == ("a.b", "teams.rotate")
