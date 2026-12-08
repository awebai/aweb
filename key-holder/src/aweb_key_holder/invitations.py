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
"""

import base64
import binascii
import json
import uuid
from datetime import UTC, datetime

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

from .keys import Refused

INVITATION_LIFETIME = 7 * 24 * 3600
VERIFIED_EMAIL = "verified_email"
INDEPENDENT_COMPARISON = "independent_comparison"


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

    async def create_invitation(self, caller, value, *, chain):
        if (
            type(value) is not dict
            or "recipient" not in value
            or not set(value) <= {"recipient", "policy", "verifier"}
            or value.get("policy") not in (VERIFIED_EMAIL, INDEPENDENT_COMPARISON)
        ):
            raise Refused("request_invalid")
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
        caller.check_time()
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            caller.check_time()
            self._check_current_person(db, trust, root, caller.identity)
            start = _now()
            db.execute(
                "INSERT INTO issuance_invitations (invitation_id, recipient, policy, "
                "verifier, verifier_key, inviter, inviter_key, inviter_chain, "
                "created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    recipient,
                    value["policy"],
                    verifier,
                    verifier_key,
                    caller.identity,
                    caller.key,
                    json.dumps(chain, sort_keys=True, separators=(",", ":")),
                    start,
                    start + INVITATION_LIFETIME,
                ),
            )
            row = db.execute(
                "SELECT * FROM issuance_invitations WHERE rowid=last_insert_rowid()"
            ).fetchone()
            return 201, self._invitation_answer(row)

    def _bound(self, db, row, raw, asked):
        """Bind ``raw`` to the invitation, or refuse; a competing key voids it."""
        if row["request"] is None:
            db.execute(
                "UPDATE issuance_invitations SET request=? WHERE invitation_id=?",
                (raw, row["invitation_id"]),
            )
            return
        if bytes(row["request"]) == raw:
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
            or not set(value) <= {"request", "statement"}
        ):
            raise Refused("request_invalid")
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
                voided = self._bound(db, row, raw, asked)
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
            invitation_id, raw, asked, trust, root, proof=proof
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
        answer["request"] = None
        if row["request"] is not None:
            bound = parse_id_certificate_request(bytes(row["request"]))["request"]
            answer["request"] = {
                "request_id": bound["request_id"],
                "id": bound["id"],
                "subject_key": bound["subject_key"],
            }
        return answer

    async def approve_request(self, caller, invitation_id, value, *, chain):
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
        caller.check_time()
        return await self._issue(invitation_id, raw, asked, trust, root)

    async def _issue(self, invitation_id, raw, asked, trust, root, *, proof=None):
        """Sign Bob's exact request after rechecking everything under the lock.

        ``proof`` is the mailbox statement a verified-email request carried; it
        is checked again here, after the last wait, so that evidence that
        expired while the holder waited signs nothing.
        """
        await self._new_identity(asked["id"], asked["subject_key"])
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = self._invitation(db, invitation_id)
            answered = self._open(row, raw)
            if answered is not None:
                return answered
            voided = self._bound(db, row, raw, asked)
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
