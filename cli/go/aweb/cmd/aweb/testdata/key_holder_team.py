"""A key holder's team with one person in it, on a test's registry.

The holder has no operation yet that adds a person to a team or signs the
organisation's record, so this signs both with the holder's own keys:
key_holder_team.py STATE REGISTRY TEAM PERSON_DID_AW PERSON_DID_KEY prints the
person's certificate ID.
"""

import asyncio
import base64
import sys
from uuid import uuid4

from awid.controller_signing import (
    parse_controller_object,
    parse_controller_request,
    sign_controller_object,
)
from awid.organisation_record import organisation_record_signing_bytes
from awid.registry import RegistryClient
from aweb_key_holder.keys import KeyStore


async def main(state, origin, name, person, person_key):
    store, registry = KeyStore.open(state), RegistryClient(origin)
    root, team = store.descriptor(), store.create_team_key(name)

    def sign(context):
        return store.sign_controller(context, actor="operator")

    async def send(controller, **request):
        await registry.controller_request(
            parse_controller_request({"domain": root.domain, **request}),
            controllers={"controller": controller},
            signer=sign,
        )

    await send(
        root,
        operation="team_register",
        name=name,
        display_name=name,
        team_did_key=team.did_key,
        visibility="private",
    )
    certificate_id = str(uuid4())
    issued = await sign_controller_object(
        parse_controller_object(
            {
                "operation": "team_certificate_issue",
                "domain": root.domain,
                "name": name,
                "certificate": {
                    "version": 1,
                    "certificate_id": certificate_id,
                    "team_id": f"{name}:{root.domain}",
                    "team_did_key": team.did_key,
                    "member_did_key": person_key,
                    "member_did_aw": person,
                    "alias": "bob",
                    "identity_scope": "global",
                    "issued_at": "2026-01-01T00:00:00Z",
                },
            }
        ),
        controller=team,
        signer=sign,
    )
    await send(
        team,
        operation="certificate_register",
        name=name,
        certificate=issued["encoded_certificate"],
    )
    record = {
        "v": 1,
        "domain": root.domain,
        "issuer": origin,
        "definition_commit": None,
        "every_agent_answers_to_a_person": True,
        "admin_team_id": f"admin:{root.domain}",
        "teams": [
            {
                "team_id": f"{each}:{root.domain}",
                "machine_ids": [],
                "permanent_agents": [],
                "operations": [],
            }
            for each in ("admin", name)
        ],
    }
    with store._connection() as db, db:
        signature = store._sign(
            db,
            root,
            organisation_record_signing_bytes(record, domain=root.domain),
            operation="organisation_record_sign",
            actor="operator",
        )
    await send(
        root,
        operation="namespace_update",
        organisation_record={
            "record": record,
            "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode(),
        },
    )
    await registry.aclose()
    print(certificate_id)


asyncio.run(main(*sys.argv[1:]))
