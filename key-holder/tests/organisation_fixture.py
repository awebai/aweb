"""Operator provisioning of a published organisation, for the tests.

The protected holder does not sign an organisation record on its routine path
(the offline founding does). These helpers stand in for that founding: they
register teams whose keys the store holds, publish the signed record, and
admit a person to a team, all on the registry's public wire.
"""

import asyncio
import base64
import json
import sys
from contextlib import aclosing
from datetime import UTC, datetime
from uuid import uuid4

from aweb_key_holder.keys import KeyStore, Refused
from awid.controller_signing import (
    parse_controller_object,
    parse_controller_request,
    sign_controller_object,
)
from awid.organisation_record import organisation_record_signing_bytes
from awid.registry import RegistryClient


def _operator(store):
    return lambda context: store.sign_controller(context, actor="fixture-operator")


def _now():
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


async def _request(store, registry, controller, operation, **parameters):
    return await registry.controller_request(
        parse_controller_request(
            {"operation": operation, "domain": controller.domain, **parameters}
        ),
        controllers={"controller": controller},
        signer=_operator(store),
    )


async def publish_organisation(store, registry, teams):
    """Publish ``teams`` ({name: [operations]}); the first one is the admin team."""
    root = store.descriptor()
    for name in teams:
        try:
            team = store.descriptor(team=name)
        except Refused:
            team = store.create_team_key(name)
            await _request(
                store,
                registry,
                root,
                "team_register",
                name=name,
                display_name=name,
                team_did_key=team.did_key,
                visibility="private",
            )
    record = {
        "v": 1,
        "domain": root.domain,
        "issuer": registry.registry_url,
        "definition_commit": None,
        "every_agent_answers_to_a_person": True,
        "admin_team_id": f"{next(iter(teams))}:{root.domain}",
        "teams": [
            {
                "team_id": f"{name}:{root.domain}",
                "machine_ids": [],
                "permanent_agents": [],
                "operations": list(operations),
            }
            for name, operations in teams.items()
        ],
    }
    with store._connection() as db, db:
        db.execute("BEGIN IMMEDIATE")
        signature = store._sign(
            db,
            root,
            organisation_record_signing_bytes(record, domain=root.domain),
            operation="fixture_organisation_record",
            actor="fixture-operator",
        )
    await _request(
        store,
        registry,
        root,
        "namespace_update",
        organisation_record={
            "record": record,
            "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode(),
        },
    )


async def admit_person(store, registry, team_name, *, person, key, alias):
    """Sign and register ``person``'s certificate of ``team_name``; its header."""
    team = store.descriptor(team=team_name)
    certificate = await sign_controller_object(
        parse_controller_object(
            {
                "operation": "team_certificate_issue",
                "domain": team.domain,
                "name": team.team,
                "certificate": {
                    "version": 1,
                    "certificate_id": str(uuid4()),
                    "team_id": f"{team_name}:{team.domain}",
                    "team_did_key": team.did_key,
                    "member_did_key": key,
                    "member_did_aw": person,
                    "alias": alias,
                    "identity_scope": "global",
                    "issued_at": _now(),
                },
            }
        ),
        controller=team,
        signer=_operator(store),
    )
    header = certificate["encoded_certificate"]
    await _request(
        store,
        registry,
        team,
        "certificate_register",
        name=team_name,
        certificate=header,
    )
    return header


async def revoke_certificate(store, registry, team_name, certificate_id):
    await _request(
        store,
        registry,
        store.descriptor(team=team_name),
        "certificate_revoke",
        name=team_name,
        certificate_id=certificate_id,
    )


async def _main(state, registry_origin, instruction):
    """One provisioning act from another process (the client's test world).

    ``instruction`` is JSON: {"teams": [names], "operations": {name: [...]}}
    publishes, the first team the admin team, and
    {"admit": {"team", "person", "key", "alias"}} prints the certificate header.
    """
    store = KeyStore.open(state)
    async with aclosing(RegistryClient(registry_origin)) as registry:
        if "teams" in instruction:
            operations = instruction.get("operations", {})
            await publish_organisation(
                store,
                registry,
                {name: operations.get(name, []) for name in instruction["teams"]},
            )
        if "admit" in instruction:
            print(await admit_person(store, registry, **_admit(instruction["admit"])))


def _admit(value):
    return {
        "team_name": value["team"],
        "person": value["person"],
        "key": value["key"],
        "alias": value["alias"],
    }


if __name__ == "__main__":
    asyncio.run(_main(sys.argv[1], sys.argv[2], json.load(sys.stdin)))
