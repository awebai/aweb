"""Team admissions: a machine asks, and the agent it runs joins its person's team.

docs/human-approval-architecture.md, "The key holder": a person signs for their
machine once, and the agents it runs are theirs, so the machine's own signed
request admits one of them to a team its person is in. Read live from the
registry, the agent is directly under the machine, the machine directly under a
person, every one of them current, and that person a current member of exactly
that team. A machine never asks for itself, for a person, or for a team that
holds any of the organisation's powers.

The certificate names the agent's own key alone and is signed once, kept before
it is registered: asking again answers the kept one. Which of its souls a team
offers is checked where the agent starts; the holder decides who may be admitted
and for whom.
"""

import base64
import logging
import time
from uuid import uuid4

from approval_service.public import public_errors
from awid.controller_signing import (
    ControllerRequestUncertain,
    ControllerSigningContext,
    ControllerSigningError,
    parse_controller_object,
    parse_controller_request,
)
from awid.id_certificates import (
    IDCertificateError,
    decode_id_chain_header,
    verify_id_chain,
)
from awid.registry import RegistryError
from awid.signing import canonical_json_bytes
from awid.team_certificate import TeamCertificateError, check_team_certificate
from awid.team_ids import build_team_id
from httpx import HTTPError

from .keys import Refused

logger = logging.getLogger(__name__)

# How long the registry's answers may stand before the signature.
EVIDENCE_SECONDS = 60


class TeamAdmissions:
    """The holder's admission route; mixed into Holder, whose signer it uses."""

    def _team_controller(self, team):
        try:
            return self.store.descriptor(team=team)
        except Refused as error:
            if error.code == "key_unavailable":
                raise Refused("team_key_not_held") from error
            raise

    async def admit_agent(self, caller, team, value):
        fields = {"did_key", "name", "id_chain", "membership"}
        if (
            type(value) is not dict
            or set(value) != fields
            or any(type(value[field]) is not str for field in fields)
        ):
            raise Refused("request_invalid")
        root, controller = self.store.descriptor(), self._team_controller(team)
        person, bundle = self._machines_agent(caller, value)
        observed = int(time.time())
        person_key = await self._current_agent(value["did_key"], bundle, person)
        await self._check_team_without_powers(root, team)
        await self._check_member(
            controller, value["membership"], person=person, person_key=person_key
        )
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            caller.check_time()
            if not 0 <= int(time.time()) - observed <= EVIDENCE_SECONDS:
                raise Refused("status_unavailable")
            if (
                self.store._descriptor(db) != root
                or self.store._descriptor(db, team=team) != controller
            ):
                raise Refused("state_changed")
            row = db.execute(
                "SELECT * FROM team_admissions WHERE team=? AND member_did_key=?",
                (team, value["did_key"]),
            ).fetchone()
            if row is not None:
                if (row["name"], row["machine"]) != (value["name"], caller.identity):
                    raise Refused("admission_conflict")
                return self._admission_answer("kept", controller, row["certificate"])
            certificate = self._sign_admission(
                db, controller, value["did_key"], value["name"], actor=caller.key
            )
            db.execute(
                "INSERT INTO team_admissions VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    team,
                    value["did_key"],
                    value["name"],
                    caller.identity,
                    person,
                    certificate,
                    int(time.time()),
                ),
            )
        await self._register_admission(controller, certificate, actor=caller.key)
        return self._admission_answer("signed", controller, certificate)

    @staticmethod
    def _admission_answer(state, controller, certificate):
        return {
            "state": state,
            "team_id": build_team_id(controller.domain, controller.team),
            "certificate": certificate,
        }

    @staticmethod
    def _machines_agent(caller, value):
        """The person above the caller, and the agent's chain, as carried."""
        try:
            bundle = decode_id_chain_header(value["id_chain"])
        except IDCertificateError as error:
            raise Refused("request_invalid") from error
        chain = [signed["certificate"] for signed in bundle["certificates"]]
        if len(chain) < 3:
            raise Refused("agent_not_this_machines")
        person, machine, agent = chain[-3:]
        if not (
            agent["id"] == value["did_key"]
            and agent["id"].startswith("did:key:")
            and agent["id"] != caller.key
            and agent["kind"] == "agent"
            and agent["parent"] == {"kind": "identity", "id": caller.identity}
            and agent["issuer_key"] == caller.key
            and machine["id"] == caller.identity
            and machine["kind"] == "agent"
            and machine["parent"] == {"kind": "identity", "id": person["id"]}
            and person["kind"] == "human"
        ):
            raise Refused("agent_not_this_machines")
        return person["id"], bundle

    @public_errors
    async def _current_agent(self, agent, bundle, person):
        """The person's current key, once the registry shows every link current."""
        subject = {"id": agent, "did_key": agent}
        domain = bundle["certificates"][-1]["certificate"]["domain"]
        evidence = await self.registry.id_chain_evidence(
            bundle, subject, domain=domain, fresh=True
        )
        checked = verify_id_chain(
            bundle, subject=subject, evidence=evidence, domain=domain
        )
        if checked["identity_valid"] is None:
            raise Refused("status_unavailable")
        if checked["identity_valid"] is not True or checked["human_id"] != person:
            raise Refused("agent_identity_invalid")
        [row] = [r for r in evidence.status["identities"] if r["id"] == person]
        return row["key_history"][-1]["entry"]["new_did_key"]

    @public_errors
    async def _check_team_without_powers(self, root, team):
        record = await self.registry.get_public_organisation_record(
            root.domain,
            controller_did_key=root.did_key,
            registry_origin=self.registry.registry_url,
        )
        team_id = build_team_id(root.domain, team)
        published = {
            entry["team_id"]: entry for entry in (record or {}).get("teams", [])
        }
        if team_id not in published:
            raise Refused("team_not_published")
        if team_id == record["admin_team_id"] or published[team_id]["operations"]:
            raise Refused("person_must_admit")

    @public_errors
    async def _check_member(self, controller, header, *, person, person_key):
        """The person's certificate, under the held key, current at the registry."""
        team_id = build_team_id(controller.domain, controller.team)
        try:
            member = check_team_certificate(
                header,
                subject_did_key=person_key,
                team_did_key=controller.did_key,
                revoked_certificate_ids=(),
                registered_certificate_ids=None,
            )
        except TeamCertificateError as error:
            raise Refused("not_a_team_member") from error
        if (
            member["team_id"] != team_id
            or member.get("member_did_aw") != person
            or member.get("identity_scope") != "global"
        ):
            raise Refused("not_a_team_member")
        status = await self.registry.get_team_certificate_status_fresh(
            controller.domain, controller.team, member["certificate_id"]
        )
        if status is None or status.get("status") != "active":
            raise Refused("not_a_team_member")
        if status.get("team_did_key") != controller.did_key:
            raise Refused("team_key_not_held")

    def _sign_admission(self, db, controller, did_key, name, *, actor):
        certificate = {
            "version": 1,
            "certificate_id": str(uuid4()),
            "team_id": build_team_id(controller.domain, controller.team),
            "team_did_key": controller.did_key,
            "member_did_key": did_key,
            "alias": name,
            "identity_scope": "local",
            "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            operation = parse_controller_object(
                {
                    "operation": "team_certificate_issue",
                    "domain": controller.domain,
                    "name": controller.team,
                    "certificate": certificate,
                }
            )
        except ControllerSigningError as error:
            raise Refused("request_invalid") from error
        signature = self.store._sign(
            db,
            controller,
            ControllerSigningContext(operation, controller).signing_bytes(),
            operation="team_certificate_issue",
            actor=actor,
        )
        certificate["signature"] = base64.b64encode(signature).rstrip(b"=").decode()
        return base64.b64encode(canonical_json_bytes(certificate)).decode()

    async def _register_admission(self, controller, certificate, *, actor):
        """The certificate's one POST. The caller reads the registry for its fate."""
        try:
            await self.registry.controller_request(
                parse_controller_request(
                    {
                        "operation": "certificate_register",
                        "domain": controller.domain,
                        "name": controller.team,
                        "certificate": certificate,
                    }
                ),
                controllers={"controller": controller},
                signer=lambda context: self.store.sign_controller(context, actor=actor),
            )
        except (RegistryError, ControllerRequestUncertain, HTTPError, OSError):
            logger.warning(
                "a kept team admission was not confirmed registered", exc_info=True
            )
