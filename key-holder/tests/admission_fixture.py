"""Operator provisioning for the disposable cross-process admission test."""

import asyncio
import base64
import json
import sys
from contextlib import aclosing
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

import httpx
from aweb_key_holder.admission import Admission, timestamp
from aweb_key_holder.keys import KeyStore
from awid.controller_signing import parse_controller_object, sign_controller_object
from awid.registry import RegistryClient, RegistryError
from awid.signing import canonical_json_bytes
from awid.team_certificate import decode_team_certificate


async def publish(store, pin, service, person_id, person_key, team_name):
    async with aclosing(RegistryClient(pin)) as registry:
        holder = Admission(
            store, registry, team=team_name, service=service, holder="fixture"
        )
        team = holder.controller
        certificate = await sign_controller_object(
            parse_controller_object(
                {
                    "operation": "team_certificate_issue",
                    "domain": team.domain,
                    "name": team.team,
                    "certificate": {
                        "version": 1,
                        "certificate_id": str(uuid4()),
                        "team_id": holder.team_id,
                        "team_did_key": team.did_key,
                        "member_did_key": person_key,
                        "member_did_aw": person_id,
                        "alias": "founder",
                        "identity_scope": "global",
                        "issued_at": timestamp(),
                    },
                }
            ),
            controller=team,
            signer=holder.signer,
        )
        await holder.registry_call(
            "certificate_register", certificate=certificate["encoded_certificate"]
        )
        await holder.registry_call(
            "server_publish",
            record={
                "v": 1,
                "type": "aweb.team-server",
                "team_id": holder.team_id,
                "team_did_key": team.did_key,
                "server_url": holder.base,
                "issued_at": timestamp(),
            },
        )
        # The product adapter assumes an already registered service. This
        # fixture provisions it as the protected operator using the public wire.
        effect = {
            "awid_team_id": holder.team_id,
            "service_url": holder.origin,
            "timestamp": timestamp(),
            "dry_run": False,
        }
        with store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            signature = store._sign(
                db,
                team,
                canonical_json_bytes({"operation": "team_service_register", **effect}),
                operation="fixture_service_register",
                actor="fixture-operator",
            )
        async with httpx.AsyncClient() as client:
            reply = await client.post(
                holder.base + "/v1/teams/service-register",
                json={
                    **effect,
                    "controller_signature": base64.b64encode(signature)
                    .decode()
                    .rstrip("="),
                },
            )
            reply.raise_for_status()
        return certificate["encoded_certificate"]


def run_with_one_lost_registration_reply(state, args):
    from aweb_key_holder.cli import main

    registry_call = Admission.registry_call
    lost = False

    async def withhold_reply(self, operation, **params):
        nonlocal lost
        result = await registry_call(self, operation, **params)
        if operation == "certificate_register" and not lost:
            certificate = decode_team_certificate(params["certificate"])
            if certificate["alias"] == "protected-recovered":
                lost = True
                (state / "fixture-lost-registration").write_text(
                    certificate["certificate_id"]
                )
                raise RegistryError(
                    "fixture withheld the committed reply", status_code=503
                )
        return result

    Admission.registry_call = withhold_reply
    sys.argv = [sys.argv[0], "--state", str(state), *args]
    main()


mode, directory, *args = sys.argv[1:]
if mode == "init":
    domain, name = args
    descriptor = KeyStore.create(Path(directory), organisation=domain).create_team_key(
        name
    )
    print(json.dumps(asdict(descriptor)))
elif mode == "publish":
    print(json.dumps(asyncio.run(publish(KeyStore.open(Path(directory)), *args))))
elif mode == "worker":
    run_with_one_lost_registration_reply(Path(directory), args)
elif mode == "effects":
    effects = [
        {
            "operation": row["operation"],
            "certificate_id": json.loads(base64.b64decode(row["payload"]))[
                "certificate_id"
            ],
        }
        for row in KeyStore.open(Path(directory)).audit()
        if row["operation"] in ("team_certificate_issue", "certificate_register")
    ]
    print(json.dumps(effects))
else:
    raise SystemExit("unknown fixture command")
