"""An organisation whose team keys are in the holder's store, for the tests.

A founded organisation's team keys are its founder's. The tests of issuance
need an admin team, a team that holds `people.issue`, people in several teams,
a revoked certificate and people issued before; the holder can keep team keys
(`create-team-key`), so the fixture makes those teams there and signs for them.
"""

import asyncio
import json
import sys
from contextlib import aclosing
from datetime import UTC, datetime
from uuid import uuid4

from aweb_key_holder.enrollment import Holder
from aweb_key_holder.founding import OPERATOR
from aweb_key_holder.founding import publish_organisation as _publish_organisation
from aweb_key_holder.keys import KeyStore, Refused
from awid.controller_signing import parse_controller_object, sign_controller_object
from awid.registry import RegistryClient
from awid.registry_types import RegistryError


def _holder(store, registry):
    return Holder(store, registry=registry, origin="https://holder.example.test")


async def found_team(holder, name):
    """The team's key in this store, made if absent, registered at the registry."""
    try:
        team = holder.store.descriptor(team=name)
    except Refused:
        team = holder.store.create_team_key(name)
    try:
        await holder._controller(
            holder.store.descriptor(),
            "team_register",
            actor=OPERATOR,
            name=name,
            display_name=name,
            team_did_key=team.did_key,
            visibility="private",
        )
    except RegistryError as error:
        if error.status_code != 409:
            raise
    return team


def organisation_record(holder, teams):
    """The record of ``teams`` ({name: [operations]}), the first the admin team."""
    domain = holder.store.descriptor().domain
    return {
        "v": 1,
        "domain": domain,
        "issuer": holder.registry.registry_url,
        "definition_commit": None,
        "every_agent_answers_to_a_person": True,
        "admin_team_id": f"{next(iter(teams))}:{domain}",
        "teams": [
            {
                "team_id": f"{name}:{domain}",
                "machine_ids": [],
                "permanent_agents": [],
                "operations": list(operations),
            }
            for name, operations in teams.items()
        ],
    }


def issue_person(holder, person, key):
    """An issued person's ID certificate, as an accepted invitation signs it."""
    with holder.store._connection() as db, db:
        db.execute("BEGIN IMMEDIATE")
        return holder._issue_person_certificate(db, person, key, actor=OPERATOR)


async def publish_organisation(store, registry, teams):
    """Publish ``teams`` ({name: [operations]}); the first one is the admin team."""
    holder = _holder(store, registry)
    for name in teams:
        await found_team(holder, name)
    await _publish_organisation(
        holder, organisation_record(holder, teams), actor=OPERATOR
    )


async def admit_person(store, registry, team_name, *, person, key, alias, address=None):
    """Sign and register ``person``'s certificate of ``team_name``; its header."""
    holder, team = _holder(store, registry), store.descriptor(team=team_name)
    fields = {
        "version": 1,
        "certificate_id": str(uuid4()),
        "team_id": f"{team.team}:{team.domain}",
        "team_did_key": team.did_key,
        "member_did_key": key,
        "member_did_aw": person,
        "alias": alias,
        "identity_scope": "global",
        "issued_at": datetime.now(UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
    }
    if address is not None:
        fields["member_address"] = address
    certificate = await sign_controller_object(
        parse_controller_object(
            {
                "operation": "team_certificate_issue",
                "domain": team.domain,
                "name": team.team,
                "certificate": fields,
            }
        ),
        controller=team,
        signer=lambda context: store.sign_controller(context, actor=OPERATOR),
    )
    await holder._controller(
        team,
        "certificate_register",
        actor=OPERATOR,
        name=team.team,
        certificate=certificate["encoded_certificate"],
    )
    return certificate["encoded_certificate"]


async def revoke_certificate(store, registry, team_name, certificate_id):
    await _holder(store, registry)._controller(
        store.descriptor(team=team_name),
        "certificate_revoke",
        actor=OPERATOR,
        name=team_name,
        certificate_id=certificate_id,
    )


async def _main(state, registry_origin, instruction):
    """The file a person registers, for the client's test world.

    ``instruction`` is JSON {"issue": {"person", "key"}}: the namespace is
    registered if it is not, and the issued certificate's file is printed.
    """
    store = KeyStore.open(state)
    async with aclosing(RegistryClient(registry_origin)) as registry:
        holder, root = _holder(store, registry), store.descriptor()
        if await registry.get_namespace_fresh(root.domain) is None:
            await holder._controller(
                root, "namespace_register", actor=OPERATOR, controller_did=root.did_key
            )
        issue = instruction["issue"]
        print(json.dumps(issue_person(holder, issue["person"], issue["key"])))


if __name__ == "__main__":
    asyncio.run(_main(sys.argv[1], sys.argv[2], json.load(sys.stdin)))
