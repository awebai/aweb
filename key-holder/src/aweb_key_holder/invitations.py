"""Issuance invitations: one person's ID, authorised once by a current person.

docs/id-certificates.md, "Human issuance and pending registration": Alice, a
current person of the organisation, fixes the recipient, domain, human kind and
verification policy when she invites, and her standing is checked then and
again when the holder signs. Under `verified_email` the holder signs Bob's own
request once it carries a mailbox-verification statement from the verifier
pinned on the invitation, bound to that exact request; Alice is not asked
again. Under `independent_comparison` the first request binds the invitation
and Alice approves that exact request after comparing its key's fingerprint
with Bob. The answer is the ordinary response file Bob's client imports and
registers with his own key. An invitation issues one ID and admits no one to a
team.

"A person's address at issuance" in the same document: the invitation fixes the
name of the address the person gets in the organisation's namespace, which the
recipient may change until it is registered. The inviter must hold a current
certificate of the team that holds the organisation operation `people.issue`
(the admin team unless the organisation record assigns it), checked when the
invitation is made and again when the holder signs; the invitation records that
team and certificate. A name held by anyone else, person or agent, refuses
before a certificate is signed. Once the person has registered the ID, the
holder registers the address with the namespace key and reads it back.
"""

import base64
import binascii
import json
import re
import uuid
from datetime import UTC, datetime
from typing import NamedTuple

from approval_service.public import PublicReader, public_errors
from approval_service.requester import read_team_member
from approval_service.verify import Refused as ApprovalRefused
from awid.controller_signing import parse_controller_request
from awid.did import stable_id_from_did_key
from awid.id_certificate_request import (
    encode_id_certificate_response,
    parse_id_certificate_request,
    parse_id_certificate_response,
)
from awid.id_certificates import IDCertificateError
from awid.mailbox_verification import (
    normalise_mailbox_address,
    verify_mailbox_statement,
)
from awid.organisation_record import team_holding
from awid.registry import DIDKeyNotFoundError, RegistryError
from awid.team_certificate import TeamCertificateError, decode_team_certificate

from .keys import Refused

INVITATION_LIFETIME = 7 * 24 * 3600
VERIFIED_EMAIL = "verified_email"
INDEPENDENT_COMPARISON = "independent_comparison"
ISSUE_PEOPLE = "people.issue"
# A person's name is the name of their address and their alias in every team of
# the organisation: the alias profile, in lower case.
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def _name(value):
    if type(value) is not str or _NAME.fullmatch(value) is None:
        raise Refused("name_invalid")
    return value


def _now():
    return int(datetime.now(UTC).timestamp())


def _time(seconds):
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(value):
    if type(value) is not str or "=" in value:
        raise Refused("request_invalid")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as error:
        raise Refused("request_invalid") from error


class Issued(NamedTuple):
    """An ID this holder issued, and the row that keeps its one address: the
    columns ``name``, ``registering`` and ``address`` of ``table`` where
    ``key`` is ``value``. Both names are this package's own, never input."""

    person: str
    identity_key: str
    certificates: list
    table: str
    key: str
    value: object


class IssuanceInvitations:
    """The holder's invitation routes; mixed into Holder, whose signer they use."""

    def _invitation_answer(self, row):
        root = self.store.descriptor()
        return {
            "invitation_id": row["invitation_id"],
            "issuer": self.origin,
            "domain": root.domain,
            "parent": {"kind": "namespace", "id": root.domain},
            "kind": "human",
            "recipient": row["recipient"],
            "name": row["name"],
            "policy": row["policy"],
            "verifier": row["verifier"],
            "expires_at": _time(row["expires_at"]),
        }

    def _invitation(self, db, invitation_id):
        row = db.execute(
            "SELECT * FROM issuance_invitations WHERE invitation_id=?",
            (invitation_id,),
        ).fetchone()
        if row is None:
            raise Refused("invitation_unknown")
        return row

    @public_errors
    async def _published_record(self, root):
        """The organisation's published record, or None before its founding."""
        return await self.registry.get_public_organisation_record(
            root.domain,
            controller_did_key=root.did_key,
            registry_origin=self.registry.registry_url,
        )

    async def _issuing_team(self, root):
        """The team that holds `people.issue` in the published organisation."""
        record = await self._published_record(root)
        if record is None:
            raise Refused("organisation_unpublished")
        return team_holding(record, ISSUE_PEOPLE)

    async def _check_issuer(self, root, *, person, key, certificate):
        """``person`` holds a current certificate of the issuing team; the
        team and the certificate."""
        team_id = await self._issuing_team(root)
        return team_id, await self._check_member(
            root, team_id, person=person, key=key, certificate=certificate
        )

    @public_errors
    async def _check_member(self, root, team_id, *, person, key, certificate):
        """``person`` holds a current certificate of ``team_id``; its ID.

        Read from the registry's public certificate status, so it holds
        whoever keeps that team's key.
        """
        try:
            claims = decode_team_certificate(certificate)
        except (TeamCertificateError, ValueError, TypeError) as error:
            raise Refused("issuing_team_required") from error
        if (
            claims.get("team_id") != team_id
            or claims.get("member_did_aw") != person
            or type(claims.get("certificate_id")) is not str
        ):
            raise Refused("issuing_team_required")
        try:
            await read_team_member(
                self.registry,
                {
                    "kind": "team_member",
                    "team_id": team_id,
                    "certificate_id": claims["certificate_id"],
                    "key": key,
                },
                organisation=root.domain,
                certificate_header=certificate,
            )
        except ApprovalRefused as error:
            if error.code == "requester_status_unavailable":
                raise Refused("status_unavailable") from error
            raise Refused("issuing_team_required") from error
        return claims["certificate_id"]

    def _controller(self, root, operation, *, actor, **parameters):
        return self.registry.controller_request(
            parse_controller_request(
                {"operation": operation, "domain": root.domain, **parameters}
            ),
            controllers={"controller": root},
            signer=lambda context: self.store.sign_controller(context, actor=actor),
        )

    @public_errors
    async def _check_name_free(self, root, name, *, actor, holder=None):
        """Nobody but ``holder`` holds ``name``, person or agent, in any case."""
        held = await self._controller(
            root, "address_holders_read", actor=actor, name=name
        )
        if any(address["did_aw"] != holder for address in held["addresses"]):
            raise Refused("name_taken")

    async def create_invitation(self, caller, value, *, chain, certificate):
        if (
            type(value) is not dict
            or not {"recipient", "name"} <= set(value)
            or not set(value) <= {"recipient", "name", "policy", "verifier"}
            or value.get("policy") not in (VERIFIED_EMAIL, INDEPENDENT_COMPARISON)
        ):
            raise Refused("request_invalid")
        name = _name(value["name"])
        try:
            recipient = normalise_mailbox_address(value["recipient"])
        except IDCertificateError as error:
            raise Refused("address_invalid") from error
        verifier = verifier_key = None
        if value["policy"] == VERIFIED_EMAIL:
            verifier = value.get("verifier")
            if verifier is None and len(self.mailbox_verifiers) == 1:
                [verifier] = self.mailbox_verifiers
            if verifier not in self.mailbox_verifiers:
                raise Refused("mailbox_verifier_untrusted")
            verifier_key = self.mailbox_verifiers[verifier]
        elif "verifier" in value:
            raise Refused("request_invalid")
        if self.gate().policy.grade("organisation.human.add") is not None:
            raise Refused("human_approval_required")
        root = self.store.descriptor()
        trust = await self.public.person(
            chain,
            person=caller.identity,
            identity_key=caller.key,
            organisation=root.domain,
        )
        team, _ = await self._check_issuer(
            root, person=caller.identity, key=caller.key, certificate=certificate
        )
        await self._check_name_free(root, name, actor=caller.key)
        caller.check_time()
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            caller.check_time()
            self._check_current_person(db, trust, root, caller.identity)
            start = _now()
            db.execute(
                "INSERT INTO issuance_invitations (invitation_id, recipient, name, "
                "policy, verifier, verifier_key, inviter, inviter_key, inviter_chain, "
                "authorising_team, inviter_certificate, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    recipient,
                    name,
                    value["policy"],
                    verifier,
                    verifier_key,
                    caller.identity,
                    caller.key,
                    json.dumps(chain, sort_keys=True, separators=(",", ":")),
                    team,
                    certificate,
                    start,
                    start + INVITATION_LIFETIME,
                ),
            )
            row = db.execute(
                "SELECT * FROM issuance_invitations WHERE rowid=last_insert_rowid()"
            ).fetchone()
            return 201, self._invitation_answer(row)

    def _bound(self, db, row, raw, asked, name):
        """Bind ``raw`` to the invitation, or refuse; a competing key voids it.

        ``name`` is the name the request's own sender asked for, kept with it.
        """
        if row["request"] is None or bytes(row["request"]) == raw:
            db.execute(
                "UPDATE issuance_invitations SET request=?, name=? "
                "WHERE invitation_id=?",
                (raw, name, row["invitation_id"]),
            )
            return
        bound = parse_id_certificate_request(bytes(row["request"]))["request"]
        if bound["subject_key"] != asked["subject_key"]:
            db.execute(
                "UPDATE issuance_invitations SET void=1 WHERE invitation_id=?",
                (row["invitation_id"],),
            )
            return "invitation_void"
        raise Refused("request_conflict")

    def _open(self, row, raw):
        """The original answer for a retry; refusals for a closed invitation."""
        if row["response"] is not None:
            if bytes(row["request"]) == raw:
                return {"state": "issued", "response": _b64(bytes(row["response"]))}
            raise Refused("invitation_consumed")
        if row["void"]:
            raise Refused("invitation_void")
        if _now() >= row["expires_at"]:
            raise Refused("invitation_expired")
        return None

    async def submit_request(self, invitation_id, value):
        if (
            type(value) is not dict
            or "request" not in value
            or not set(value) <= {"request", "statement", "name"}
        ):
            raise Refused("request_invalid")
        name = _name(value["name"]) if "name" in value else None
        raw = _unb64(value["request"])
        proof = _unb64(value["statement"]) if "statement" in value else None
        try:
            asked = parse_id_certificate_request(raw)["request"]
        except IDCertificateError as error:
            raise Refused("request_invalid") from error
        root = self.store.descriptor()
        with self.store._connection() as db:
            row = self._invitation(db, invitation_id)
        if (
            asked["operation"] != "issue"
            or asked["kind"] != "human"
            or asked["invitation_id"] != invitation_id
            or asked["domain"] != root.domain
            or asked["parent"] != {"kind": "namespace", "id": root.domain}
            or stable_id_from_did_key(asked["subject_key"]) != asked["id"]
        ):
            raise Refused("request_binding_mismatch")
        answered = self._open(row, raw)
        if answered is not None:
            return 200, answered
        if row["policy"] == INDEPENDENT_COMPARISON:
            if proof is not None:
                raise Refused("policy_requires_comparison")
            with self.store._connection() as db, db:
                db.execute("BEGIN IMMEDIATE")
                row = self._invitation(db, invitation_id)
                answered = self._open(row, raw)
                if answered is not None:
                    return 200, answered
                if row["name"] is None:
                    raise Refused("invitation_void")
                voided = self._bound(db, row, raw, asked, name or row["name"])
            if voided:
                raise Refused(voided)
            return 202, {
                "state": "pending",
                "waiting_for": "inviter_comparison",
                "request_id": asked["request_id"],
                "subject_key": asked["subject_key"],
            }
        self._check_mailbox_evidence(row, raw, proof)
        trust = await self.public.person(
            json.loads(row["inviter_chain"]),
            person=row["inviter"],
            identity_key=row["inviter_key"],
            organisation=root.domain,
        )
        return 200, await self._issue(
            invitation_id, raw, asked, trust, root, proof=proof, name=name
        )

    def _check_mailbox_evidence(self, row, raw, proof):
        """The statement binds this exact request, from the invitation's
        verifier at the key the holder still trusts, and is valid now."""
        if proof is None:
            raise Refused("mailbox_verification_required")
        if self.mailbox_verifiers.get(row["verifier"]) != row["verifier_key"]:
            raise Refused("mailbox_verifier_untrusted")
        try:
            verify_mailbox_statement(
                proof,
                verifier=row["verifier"],
                verifier_key=row["verifier_key"],
                audience=self.origin,
                request=raw,
                address=row["recipient"],
                now=datetime.now(UTC),
            )
        except IDCertificateError as error:
            raise Refused("mailbox_" + error.code) from error

    async def show_invitation(self, caller, invitation_id):
        with self.store._connection() as db:
            row = self._invitation(db, invitation_id)
        if caller.identity != row["inviter"]:
            raise Refused("not_the_inviter")
        caller.check_time()
        answer = self._invitation_answer(row)
        answer["state"] = (
            "issued"
            if row["response"] is not None
            else "void"
            if row["void"]
            else "expired"
            if _now() >= row["expires_at"]
            else "pending"
        )
        answer["address"] = row["address"]
        answer["request"] = None
        if row["request"] is not None:
            bound = parse_id_certificate_request(bytes(row["request"]))["request"]
            answer["request"] = {
                "request_id": bound["request_id"],
                "id": bound["id"],
                "subject_key": bound["subject_key"],
            }
        return answer

    async def approve_request(
        self, caller, invitation_id, value, *, chain, certificate
    ):
        if type(value) is not dict or set(value) != {"request_id", "subject_key"}:
            raise Refused("request_invalid")
        with self.store._connection() as db:
            row = self._invitation(db, invitation_id)
        if caller.identity != row["inviter"]:
            raise Refused("not_the_inviter")
        if row["policy"] != INDEPENDENT_COMPARISON:
            raise Refused("policy_not_comparison")
        if row["request"] is None:
            raise Refused("request_conflict")
        raw = bytes(row["request"])
        asked = parse_id_certificate_request(raw)["request"]
        if (
            asked["request_id"] != value["request_id"]
            or asked["subject_key"] != value["subject_key"]
        ):
            raise Refused("request_conflict")
        root = self.store.descriptor()
        trust = await self.public.person(
            chain,
            person=caller.identity,
            identity_key=caller.key,
            organisation=root.domain,
        )
        team, _ = await self._check_issuer(
            root, person=caller.identity, key=caller.key, certificate=certificate
        )
        caller.check_time()
        # The certificate presented now authorises the signing: the inviter's
        # may have been reissued since the invitation.
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE issuance_invitations SET authorising_team=?, "
                "inviter_certificate=? WHERE invitation_id=? AND response IS NULL",
                (team, certificate, invitation_id),
            )
        return await self._issue(invitation_id, raw, asked, trust, root)

    async def _issue(
        self, invitation_id, raw, asked, trust, root, *, proof=None, name=None
    ):
        """Sign Bob's exact request after rechecking everything under the lock.

        ``proof`` is the mailbox statement a verified-email request carried; it
        is checked again here, after the last wait, so that evidence that
        expired while the holder waited signs nothing. ``name`` is the name
        Bob asked for in place of the invitation's. The inviter's standing in
        the issuing team and the name are read again here, before the lock.
        """
        with self.store._connection() as db:
            row = self._invitation(db, invitation_id)
        answered = self._open(row, raw)
        if answered is not None:
            return answered
        if row["name"] is None:
            raise Refused("invitation_void")
        name = name or row["name"]
        await self._new_identity(asked["id"], asked["subject_key"])
        await self._check_issuer(
            root,
            person=row["inviter"],
            key=row["inviter_key"],
            certificate=row["inviter_certificate"],
        )
        await self._check_name_free(
            root, name, actor=row["inviter_key"], holder=asked["id"]
        )
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = self._invitation(db, invitation_id)
            answered = self._open(row, raw)
            if answered is not None:
                return answered
            voided = self._bound(db, row, raw, asked, name)
            if voided:
                db.commit()
                raise Refused(voided)
            if self.gate(db).policy.grade("organisation.human.add") is not None:
                raise Refused("state_changed")
            if row["policy"] == VERIFIED_EMAIL:
                self._check_mailbox_evidence(row, raw, proof)
            self._check_current_person(db, trust, root, row["inviter"])
            self._check_enrollment_available(db, asked["id"])
            issued = self._issue_person_certificate(
                db, asked["id"], asked["subject_key"], actor=row["inviter_key"]
            )
            response = encode_id_certificate_response(
                asked["request_id"],
                {
                    "v": 1,
                    "type": "aweb.id-chain",
                    "certificates": [issued["certificate"]],
                },
            )
            parse_id_certificate_response(response, request=raw)
            db.execute(
                "UPDATE issuance_invitations SET response=? WHERE invitation_id=?",
                (response, invitation_id),
            )
            return {"state": "issued", "response": _b64(response)}

    async def register_address(self, caller, invitation_id, value):
        """Register the issued person's address, once their ID is registered.

        The caller is the person the invitation issued, signing with the
        identity key its request is bound to. ``name`` replaces the
        invitation's until a registration has begun (``_give_address``).
        """
        if type(value) is not dict or not set(value) <= {"name"}:
            raise Refused("request_invalid")
        with self.store._connection() as db:
            row = self._invitation(db, invitation_id)
        if row["response"] is None:
            raise Refused("request_conflict")
        raw = bytes(row["request"])
        asked = parse_id_certificate_request(raw)["request"]
        if (caller.identity, caller.key) != (asked["id"], asked["subject_key"]):
            raise Refused("not_the_subject")
        caller.check_time()
        if row["name"] is None:
            raise Refused("invitation_void")
        response = parse_id_certificate_response(bytes(row["response"]), request=raw)
        issued = Issued(
            asked["id"],
            asked["subject_key"],
            response["chain"]["certificates"],
            "issuance_invitations",
            "invitation_id",
            invitation_id,
        )
        name = _name(value["name"]) if "name" in value else row["name"]
        return {"address": await self._give_address(issued, name)}

    def _address_row(self, db, issued):
        return db.execute(
            f"SELECT name, registering, address FROM {issued.table} "
            f"WHERE {issued.key}=?",
            (issued.value,),
        ).fetchone()

    async def _give_address(self, issued, name):
        """The one address of an ID this holder issued, ``name`` if it has
        none yet.

        The holder checks at the registry that the ID is enrolled and current
        under the certificate it signed, with that key, then signs
        `address_register` with the namespace key and reads the address back.

        The name is committed to the row before the registry is asked, and a
        call that finds a registration begun finishes that name whatever it
        asks for: the registry may already hold it from a call whose answer
        was lost. Only the registry's refusal of the name releases it for
        another.
        """
        with self.store._connection() as db:
            row = self._address_row(db, issued)
        if row["address"] is not None:
            return row["address"]
        root = self.store.descriptor()
        await self._check_registered(issued, root)
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = self._address_row(db, issued)
            if row["address"] is not None:
                return row["address"]
            if row["registering"] is None:
                db.execute(
                    f"UPDATE {issued.table} SET registering=? WHERE {issued.key}=?",
                    (name, issued.value),
                )
            else:
                name = row["registering"]
        actor = issued.identity_key
        try:
            await self._check_name_free(root, name, actor=actor, holder=issued.person)
            address = await self._register_address(root, name, issued)
        except Refused as error:
            if error.code == "name_taken":
                # Another ID holds the name, so this one does not.
                with self.store._connection() as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute(
                        f"UPDATE {issued.table} SET registering=NULL "
                        f"WHERE {issued.key}=? AND registering=? AND address IS NULL",
                        (issued.value, name),
                    )
            raise
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                f"UPDATE {issued.table} SET name=?, address=? "
                f"WHERE {issued.key}=? AND address IS NULL",
                (name, address, issued.value),
            )
            return self._address_row(db, issued)["address"]

    async def _check_registered(self, issued, root):
        """The registry holds the ID this holder issued, under its key, and it
        is current now: not from an earlier read, so that the operator's
        revocation counts from the next act."""
        try:
            current = await self.registry.resolve_key_fresh(issued.person)
        except DIDKeyNotFoundError as error:
            raise Refused("id_not_registered") from error
        except RegistryError as error:
            raise Refused("status_unavailable") from error
        if (
            current.current_did_key != issued.identity_key
            or current.id_tree is None
            or not current.id_tree.enrolled
        ):
            raise Refused("id_not_registered")
        trust = await PublicReader(self.registry).person(
            issued.certificates,
            person=issued.person,
            identity_key=issued.identity_key,
            organisation=root.domain,
        )
        if trust.namespace_issuer != root.did_key:
            raise Refused("id_not_registered")

    @public_errors
    async def _register_address(self, root, name, issued):
        try:
            await self._controller(
                root,
                "address_register",
                actor=issued.identity_key,
                name=name,
                did_aw=issued.person,
                current_did_key=issued.identity_key,
            )
        except RegistryError as error:
            if error.status_code == 409:
                raise Refused("name_taken") from error
            raise
        held = await self.registry.resolve_address_fresh(root.domain, name)
        if (
            held is None
            or held.did_aw != issued.person
            or held.current_did_key != issued.identity_key
        ):
            raise Refused("status_unavailable")
        return f"{root.domain}/{name}"
