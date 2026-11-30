"""The namespace controller's signed projection of an applied definition."""

from __future__ import annotations

import re
from typing import Any, NotRequired, TypedDict, cast

from awid.did import validate_stable_id
from awid.id_certificates import verify_ed25519
from awid.log import require_canonical_server_origin
from awid.signature_wire import Base64Profile, decode_base64
from awid.signing import canonical_json_bytes


class PermanentAgent(TypedDict):
    did_aw: str
    owner_did_aw: NotRequired[str]


class OrganisationTeam(TypedDict):
    team_id: str
    people: list[str]
    machine_ids: list[str]
    permanent_agents: list[PermanentAgent]
    operations: list[str]


class OrganisationRecord(TypedDict):
    v: int
    domain: str
    issuer: str
    definition_commit: str | None
    every_agent_answers_to_a_person: bool
    admin_team_id: str
    admitted_people: list[str]
    teams: list[OrganisationTeam]


_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TEAM_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?")
_MACHINE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
_OPERATION = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_SIGNATURE_PREFIX = b"aweb.organisation-record/1\n"


def validate_organisation_domain(domain: str) -> None:
    if (
        type(domain) is not str
        or len(domain) > 253
        or any(not _DNS_LABEL.fullmatch(label) for label in domain.split("."))
    ):
        raise ValueError("invalid organisation domain")


def _object(
    value: Any, fields: set[str], *, optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    if type(value) is not dict or not fields <= value.keys() <= fields | optional:
        raise ValueError("invalid organisation record fields")
    return value


def _items(value: Any) -> list[Any]:
    if type(value) is not list:
        raise ValueError("invalid organisation record list")
    return value


def _identifier(value: Any, pattern: re.Pattern[str]) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        raise ValueError("invalid organisation record identifier")
    return value


def _did_aw(value: Any) -> str:
    if type(value) is not str or validate_stable_id(value) != value:
        raise ValueError("invalid organisation record did:aw")
    return value


def _unique(values: list[str]) -> set[str]:
    unique = set(values)
    if len(unique) != len(values):
        raise ValueError("duplicate organisation record identifier")
    return unique


def _team_id(value: Any, domain: str) -> str:
    if type(value) is not str:
        raise ValueError("invalid organisation team ID")
    name, _, team_domain = value.partition(":")
    if team_domain != domain or not _TEAM_NAME.fullmatch(name):
        raise ValueError("invalid organisation team ID")
    return value


def validate_organisation_record(value: Any, *, domain: str) -> OrganisationRecord:
    record = _object(
        value,
        {
            "v",
            "domain",
            "issuer",
            "definition_commit",
            "every_agent_answers_to_a_person",
            "admin_team_id",
            "admitted_people",
            "teams",
        },
    )
    validate_organisation_domain(domain)
    if type(record["v"]) is not int or record["v"] != 1 or record["domain"] != domain:
        raise ValueError("invalid organisation record version or domain")
    if type(record["issuer"]) is not str:
        raise ValueError("invalid organisation record issuer")
    require_canonical_server_origin(record["issuer"])
    if record["definition_commit"] is not None:
        _identifier(record["definition_commit"], _COMMIT)
    if type(record["every_agent_answers_to_a_person"]) is not bool:
        raise ValueError("invalid organisation record person rule")
    admin = _team_id(record["admin_team_id"], domain)
    admitted = _unique(
        [_did_aw(person) for person in _items(record["admitted_people"])]
    )
    teams = []
    operations: list[str] = []
    declared_agents: set[str] = set()
    owners: set[str] = set()
    for value in _items(record["teams"]):
        team = _object(
            value,
            {"team_id", "people", "machine_ids", "permanent_agents", "operations"},
        )
        team_id = _team_id(team["team_id"], domain)
        teams.append(team_id)
        operations.extend(
            _identifier(operation, _OPERATION)
            for operation in _items(team["operations"])
        )
        people = _unique([_did_aw(person) for person in _items(team["people"])])
        if not people <= admitted:
            raise ValueError("organisation team person was not admitted")
        _unique(
            [
                _identifier(machine, _MACHINE_ID)
                for machine in _items(team["machine_ids"])
            ]
        )
        agents = []
        for value in _items(team["permanent_agents"]):
            agent = _object(value, {"did_aw"}, optional=frozenset({"owner_did_aw"}))
            agents.append(_did_aw(agent["did_aw"]))
            if "owner_did_aw" in agent:
                owners.add(_did_aw(agent["owner_did_aw"]))
        declared_agents.update(_unique(agents))
        if team_id == admin and not (people or agents):
            raise ValueError("organisation admin team has no members")
    if admin not in _unique(teams):
        raise ValueError("organisation admin team is missing")
    if not owners <= admitted | declared_agents:
        raise ValueError("organisation permanent agent owner is absent from the record")
    _unique(operations)
    return cast(OrganisationRecord, record)


def organisation_record_signing_bytes(value: Any, *, domain: str) -> bytes:
    record = validate_organisation_record(value, domain=domain)
    return _SIGNATURE_PREFIX + canonical_json_bytes(dict(record))


def _signed_record(value: Any) -> tuple[Any, bytes]:
    signed = _object(value, {"record", "signature"})
    encoded = signed["signature"]
    if type(encoded) is not str or len(encoded) != 86:
        raise ValueError("invalid organisation record signature encoding")
    return signed["record"], decode_base64(encoded, profile=Base64Profile.CANONICAL_URL)


def validate_signed_organisation_record(value: Any, *, domain: str) -> None:
    record, _ = _signed_record(value)
    validate_organisation_record(record, domain=domain)


def verify_organisation_record(
    value: Any, *, domain: str, registry_origin: str, controller_did_key: str
) -> OrganisationRecord:
    """Verify for an independently selected origin and current controller."""
    record, signature = _signed_record(value)
    record = validate_organisation_record(record, domain=domain)
    if record["issuer"] != require_canonical_server_origin(registry_origin):
        raise ValueError("organisation record names another registry")
    verify_ed25519(
        controller_did_key,
        _SIGNATURE_PREFIX + canonical_json_bytes(dict(record)),
        signature,
    )
    return record
