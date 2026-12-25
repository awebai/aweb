"""The namespace acts of an organisation whose namespace key is held here.

An organisation that issues its people while nobody is at a keyboard keeps
its namespace key in this holder and nothing else of it: its team keys stay
with its founder, whose client founds and runs the organisation as it does
with a local key and asks the holder for each act of the namespace key
(docs/human-approval-architecture.md, "The key holder"; one domain for an
organisation and its people, decided 24 Dec 2026). The acts are a closed
list. The holder performs each at the registry itself: no signature is
handed out.

Before the organisation record is published, only the founder the operator
named may ask, and once they have an ID, only while it is current. After it, a current identity of the organisation that holds
a current certificate of the admin team may, and for a new team one of the
team that holds ``teams.create``.
"""

import json
import logging
from collections.abc import Callable
from typing import NamedTuple

from approval_service.encoding import encode
from awid.controller_signing import (
    ControllerSigningContext,
    ControllerSigningError,
    parse_controller_object,
    parse_controller_request,
)
from awid.did import stable_id_from_did_key
from awid.organisation_record import team_holding
from awid.registry_types import DIDKeyNotFoundError, RegistryError

from .invitations import Issued, _name
from .keys import Refused

logger = logging.getLogger(__name__)

OPERATOR = "operator"
CREATE_TEAMS = "teams.create"


class RegistryRefused(Refused):
    """The registry refused an act the holder asked of it. Its status and
    code go to the asker, who settles a retry by them as with a key at hand."""

    def __init__(self, status, code):
        super().__init__("registry_refused")
        self.registry = {"status": status, "code": code}


def name_founder(holder, person, identity_key):
    """The operator's one act: who founds this organisation."""
    root = holder.store.descriptor()
    try:
        derived = stable_id_from_did_key(identity_key)
    except ValueError as error:
        raise Refused("identity_key_mismatch") from error
    if derived != person:
        raise Refused("identity_key_mismatch")
    with holder.store._connection() as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT person, identity_key FROM founding").fetchone()
        if row is None:
            db.execute(
                "INSERT INTO founding (only_row, person, identity_key) VALUES (1, ?, ?)",
                (person, identity_key),
            )
        elif tuple(row) != (person, identity_key):
            raise Refused("organisation_already_founded")
    return {
        "organisation": root.domain,
        "controller": root.did_key,
        "founder": person,
        "identity_key": identity_key,
    }


def _founding(db):
    return db.execute("SELECT * FROM founding").fetchone()


def _close_founding(holder):
    """The record is published: the founder's authority is over for good."""
    with holder.store._connection() as db:
        row = _founding(db)
        if row is not None and not row["closed"]:
            with db:
                db.execute("UPDATE founding SET closed=1")


async def _asker(holder, caller, chain, certificate, operation):
    """Who asks: ``"founder"`` until the record is published, else ``"member"``:
    a current identity of the organisation that holds a current certificate
    of the team the act needs, as for an issuance invitation. Anyone else is
    refused."""
    root = holder.store.descriptor()
    record = await holder._published_record(root)
    if record is None:
        with holder.store._connection() as db:
            row = _founding(db)
        if row is not None and row["closed"]:
            # The registry has lost a record it had: nobody can show a
            # standing in the organisation, and the founder has no other.
            raise Refused("organisation_unpublished")
        if row is None or (row["person"], row["identity_key"]) != (
            caller.identity,
            caller.key,
        ):
            raise Refused("not_the_founder")
        return "founder"
    _close_founding(holder)
    team_id = record["admin_team_id"]
    if operation == "team_register":
        team_id = team_holding(record, CREATE_TEAMS)
    await holder.admit(caller, chain)
    await holder._check_member(
        root, team_id, person=caller.identity, key=caller.key, certificate=certificate
    )
    return "member"


async def serve(holder, caller, value, *, chain, certificate):
    """Perform one namespace act for ``caller``; what the registry answered."""
    if type(value) is not dict or type(value.get("operation")) is not str:
        raise Refused("request_invalid")
    operation, given = value["operation"], set(value) - {"operation"}
    act = ACTS.get(operation)
    if act is None:
        raise Refused("operation_not_served")
    if given != set(act.fields):
        raise Refused("request_invalid")
    asker = await _asker(holder, caller, chain, certificate, operation)
    if act.founding and asker != "founder":
        raise Refused("organisation_already_founded")
    if asker == "founder" and not act.before_id:
        # The operator's revocation of the founder's ID ends their founding.
        await holder._check_registered(_founder_id(holder), holder.store.descriptor())
    caller.check_time()
    try:
        return await act.perform(
            holder, caller, asker, **{name: value[name] for name in act.fields}
        )
    except ControllerSigningError as error:
        # What was asked is not a well-formed act of this namespace.
        raise Refused("request_invalid") from error
    except RegistryError as error:
        logger.warning(
            "registry refused %s: status=%s code=%s detail=%s",
            operation,
            error.status_code,
            error.code,
            error.detail,
        )
        if error.status_code == 429 or error.status_code >= 500:
            raise Refused("status_unavailable") from error
        raise RegistryRefused(error.status_code, error.code) from error


async def _namespace_register(holder, caller, asker):
    root = holder.store.descriptor()
    namespace = await holder.registry.get_namespace_fresh(
        root.domain, registry_origin=holder.registry.registry_url
    )
    if namespace is None:
        await holder._controller(
            root, "namespace_register", actor=caller.key, controller_did=root.did_key
        )
    elif namespace.controller_did != root.did_key:
        # Naming this key in such a domain's DNS would be a key change.
        raise Refused("namespace_under_another_key")
    return {"domain": root.domain, "controller": root.did_key}


def founder_certificate(holder, person, identity_key):
    """The founder's ID certificate, signed once: the same bytes on a retry.
    It gives no approval evidence, so a configured requirement refuses it."""
    with holder.store._connection() as db, db:
        db.execute("BEGIN IMMEDIATE")
        if holder.gate(db).policy.grade("organisation.human.add") is not None:
            raise Refused("human_approval_required")
        row = db.execute(
            "SELECT person, identity_key, certificate FROM founding"
        ).fetchone()
        if row is None or tuple(row[:2]) != (person, identity_key):
            raise Refused("not_the_founder")
        if row[2] is not None:
            return {"certificate": json.loads(row[2])}
        issued = holder._issue_person_certificate(
            db, person, identity_key, actor=identity_key
        )
        db.execute(
            "UPDATE founding SET certificate=?", (json.dumps(issued["certificate"]),)
        )
        return {"certificate": issued["certificate"]}


async def _founder_certificate(holder, caller, asker):
    return founder_certificate(holder, caller.identity, caller.key)


def _founder_id(holder):
    """The ID this holder issued the founder."""
    with holder.store._connection() as db:
        row = db.execute(
            "SELECT person, identity_key, certificate FROM founding"
        ).fetchone()
    if row is None or row["certificate"] is None:
        raise Refused("id_not_registered")
    return Issued(
        row["person"],
        row["identity_key"],
        [json.loads(row["certificate"])],
        "founding",
        "only_row",
        1,
    )


async def _founder_address(holder, caller, asker, *, name):
    """The founder's address, given as an invited person's is."""
    return {"address": await holder._give_address(_founder_id(holder), _name(name))}


async def _team_register(holder, caller, asker, *, name, display_name, team_did_key):
    """Register a team under the key its creator made and keeps."""
    return await holder._controller(
        holder.store.descriptor(),
        "team_register",
        actor=caller.key,
        name=name,
        display_name=display_name,
        team_did_key=team_did_key,
        visibility="private",
    )


async def _address_claim(holder, caller, asker, *, address_name, **claim):
    """Countersign a permanent agent's claim of its ID and its address, which
    the agent's own key has signed; the registry takes both or neither.

    No certificate is signed for the agent: that comes from the person it
    answers to. An ID that is registered already is refused, unless it holds
    this very address, as after a lost answer; and so is one that this holder
    issued to a person. The claim is kept before it is signed, and a person's
    ID is not issued for it afterwards (``_check_enrollment_available``).
    """
    if asker != "member":
        raise Refused("organisation_unpublished")
    proof = claim["did_log_proof"]
    if (
        (claim["identity_custody"], claim["namespace_custody"]) != ("self", "self")
        or type(proof) is not dict
        or proof.get("seq") != 1
        or type(claim["did_aw"]) is not str
    ):
        raise Refused("request_invalid")
    root = holder.store.descriptor()
    name, agent = _name(address_name), claim["did_aw"]
    address = f"{root.domain}/{name}"
    try:
        await holder.registry.resolve_key_fresh(agent)
    except DIDKeyNotFoundError:
        pass
    else:
        held = await holder.registry.resolve_address_fresh(root.domain, name)
        if held is None or (held.did_aw, held.current_did_key) != (
            agent,
            claim["current_did_key"],
        ):
            raise Refused("id_already_registered")
        return {"address": address}
    await holder._check_name_free(root, name, actor=caller.key, holder=agent)
    request = parse_controller_request(
        {
            "operation": "address_claim",
            "domain": root.domain,
            "address_name": name,
            "dry_run": False,
            **claim,
        }
    )
    # The agent's own signature is checked before its ID is kept as an agent's.
    ControllerSigningContext(
        request, root, registry_origin=holder.registry.registry_url
    ).signing_bytes()
    with holder.store._connection() as db, db:
        db.execute("BEGIN IMMEDIATE")
        if holder.store.person_revision(db, agent):
            raise Refused("id_already_registered")
        db.execute(
            "INSERT INTO agent_claims VALUES (?, ?) "
            "ON CONFLICT(did_aw) DO UPDATE SET name=excluded.name",
            (agent, name),
        )
    await holder.registry.controller_request(
        request,
        controllers={"controller": root},
        signer=lambda context: holder.store.sign_controller(context, actor=caller.key),
    )
    return {"address": address}


async def _organisation_record(holder, caller, asker, *, record):
    """Sign and publish ``record``: the first one create-only, by the
    founder; a later one in its place, by an admin."""
    await publish_organisation(
        holder, record, actor=caller.key, create_only=asker == "founder"
    )
    _close_founding(holder)
    return {"record": record}


async def _delivery_origin(holder, caller, asker, *, origin):
    return await holder._controller(
        holder.store.descriptor(),
        "namespace_update",
        actor=caller.key,
        default_delivery_origin=origin,
    )


class Act(NamedTuple):
    """One act of the namespace key: what performs it, the fields it takes,
    whether only the founding may ask it, and whether it comes before the
    founder has an ID: every other act of a founding needs that ID current."""

    perform: Callable
    fields: tuple = ()
    founding: bool = False
    before_id: bool = False


ACTS = {
    "namespace_register": Act(_namespace_register, founding=True, before_id=True),
    "founder_certificate": Act(_founder_certificate, founding=True, before_id=True),
    "founder_address": Act(_founder_address, ("name",), founding=True),
    "team_register": Act(_team_register, ("name", "display_name", "team_did_key")),
    "address_claim": Act(
        _address_claim,
        (
            "address_name",
            "did_aw",
            "current_did_key",
            "timestamp",
            "identity_custody",
            "namespace_custody",
            "identity_signature",
            "did_log_proof",
        ),
    ),
    "organisation_record": Act(_organisation_record, ("record",)),
    "delivery_origin": Act(_delivery_origin, ("origin",)),
}


async def publish_organisation(holder, record, *, actor, create_only=False):
    """Sign ``record`` with the namespace key and publish it. Nothing else
    in the holder signs an organisation record."""
    root = holder.store.descriptor()
    operation = parse_controller_object(
        {
            "operation": "organisation_record_sign",
            "domain": root.domain,
            "record": record,
        }
    )
    with holder.store._connection() as db, db:
        db.execute("BEGIN IMMEDIATE")
        signature = holder.store._sign(
            db,
            root,
            ControllerSigningContext(
                operation, root, registry_origin=holder.registry.registry_url
            ).signing_bytes(),
            operation="organisation_record_sign",
            actor=actor,
        )
    parameters = {
        "organisation_record": {
            "record": record,
            "signature": encode(signature),
        }
    }
    if create_only:
        parameters["organisation_record_create_only"] = True
    try:
        await holder._controller(root, "namespace_update", actor=actor, **parameters)
    except RegistryError as error:
        if create_only and error.status_code == 409:
            raise Refused("organisation_already_founded") from error
        raise
