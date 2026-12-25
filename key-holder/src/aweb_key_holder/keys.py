"""Private org keys and the durable signature record; never a sign-bytes port.

Deploy this directory only into the holder process. The calling application
must receive public descriptors/results and no mount or database role here.
"""

import base64
import os
import secrets
import sqlite3
import stat
import time
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
from uuid import uuid4

from approval_service.canonical import canonical, parse
from approval_service.verify import Refused as ApprovalRefused
from awid.controller_signing import (
    ControllerDescriptor,
    ControllerObjectRequest,
    ControllerRequest,
    ControllerSigningContext,
)
from awid.did import did_from_public_key, did_key_from_signing_key, generate_keypair
from awid.signing import sign_message
from nacl.public import PublicKey, SealedBox


class Refused(ApprovalRefused):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


HOLDER_REFUSAL_MESSAGES = {
    "cutoff_invalid": (
        "Give the cutoff as an ISO 8601 time with its zone, such as 2026-12-20T09:00:00Z."
    ),
    "person_not_in_organisation": (
        "The registry holds no such ID under this organisation; nothing was signed."
    ),
    "metadata_check_unavailable": (
        "Check the reviewed metadata pin, its private cache and the holder state."
    ),
    "attestation_assessment_unavailable": (
        "The pending enrolment predates the attestation inventory. "
        "Let it expire or remove it and start the enrolment again."
    ),
    "human_approval_source_required": (
        "The last applied policy required approval. Pass the rendered file "
        "with --human-approval-config FILE or HUMAN_APPROVAL_CONFIG_FILE. "
        "To turn approval off, explicitly render an empty human_approval section."
    ),
    "organisation_already_founded": (
        "This organisation already has its founder, or its record; nothing was changed."
    ),
    "not_the_founder": (
        "This organisation has no record yet, and only the founder its "
        "operator named may found it."
    ),
    "registry_refused": (
        "The registry refused this act; nothing else was changed. Its "
        "status and code are in this answer."
    ),
    "namespace_under_another_key": (
        "The registry holds this domain under another key. This holder founds "
        "only a domain that is not registered yet; nothing was changed."
    ),
    "human_approval_hardware_grading_required": (
        "The hardware requirement needs --grading hardware and --mds-cache DIR. "
        "Passkey-only grading cannot satisfy it."
    ),
}


# Explicit holder rules, not an automatic import of every future SDK operation.
# Destructive key changes and human issuance have separate authority paths.
ROUTINE = frozenset(
    {
        "namespace_register",
        "namespace_update",
        "team_register",
        "team_visibility",
        "certificate_register",
        "certificate_revoke",
        "address_register",
        "address_holders_read",
        "address_update",
        "address_delete",
        "address_reassign",
        "team_read",
        "certificate_list",
        "member_read",
        "revocations_read",
        "server_publish",
        "team_certificate_issue",
        "team_server_sign",
        "address_replacement",
        "address_claim",
        "address_claim_proof",
        "namespace_id_issue",
    }
)
# Root acts of the holder's own organisation that only its operator runs, at
# the server's terminal: replacing a lost or stolen key and revoking a person
# (docs/id-certificates.md:402-414, 639-648). They are never routine signing
# and have no HTTP route (aweb-adyx.43.10).
OPERATOR = frozenset({"namespace_reset", "id_revoke"})


def _private(path, mode, *, directory=False):
    try:
        info = path.lstat()
    except OSError as error:
        raise Refused("storage_unavailable") from error
    kind_ok = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not kind_ok or stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.getuid():
        raise Refused("storage_permissions")


class KeyStore:
    def __init__(self, directory):
        self.directory = Path(directory).absolute()

    @classmethod
    def create(cls, directory, *, organisation):
        seed, public_key = generate_keypair()
        descriptor = ControllerDescriptor(
            "namespace",
            organisation,
            did_from_public_key(public_key),
            uuid4().hex,
            0,
        )
        store = cls(directory)
        try:
            store.directory.mkdir(mode=0o700)
        except FileExistsError as error:
            raise Refused("already_initialized") from error
        _private(store.directory, 0o700, directory=True)
        database = store.directory / "holder.sqlite"
        fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with sqlite3.connect(database) as db:
            db.executescript(
                files(__package__).joinpath("migrations/001_keys.sql").read_text()
            )
            db.execute(
                "INSERT INTO configuration VALUES (?, ?)",
                (organisation, secrets.token_bytes(32)),
            )
            db.execute(
                "INSERT INTO keys VALUES (?, ?, ?, ?, ?, ?)",
                (
                    descriptor.key_reference,
                    "namespace",
                    "",
                    0,
                    descriptor.did_key,
                    seed,
                ),
            )
        store.migrate()
        return store

    @classmethod
    def open(cls, directory):
        store = cls(directory)
        with store._connection() as db:
            store._refuse_legacy_configuration(db)
            if db.execute("PRAGMA user_version").fetchone()[0] != 10:
                raise Refused("schema_unavailable")
            if db.execute("SELECT count(*) FROM configuration").fetchone()[0] != 1:
                raise Refused("storage_unavailable")
        return store

    def migrate(self, *, policy=None):
        with self._connection() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 1:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/002_enrollment.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 2
            if version == 2:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/003_issuing.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 3
            if version == 3:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/004_person_history.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 4
            if version == 4:
                approved = (
                    db.execute("SELECT human_issuance FROM configuration").fetchone()[0]
                    == "approved"
                )
                if approved and (
                    policy is None or policy.grade("organisation.human.add") is None
                ):
                    raise Refused("legacy_human_issuance_write_human_approval")
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/005_human_approval.sql")
                    .read_text()
                )
                if policy is not None:
                    self.observe_policy(db, policy, legacy_approved=approved)
                db.execute("COMMIT")
                version = 5
            if version == 5:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/006_attestation_inventory.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 6
            if version == 6:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/007_issuance_invitations.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 7
            if version == 7:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/008_issuance_names.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 8
            if version == 8:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/009_founding.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 9
            if version == 9:
                db.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + files(__package__)
                    .joinpath("migrations/010_agent_claims.sql")
                    .read_text()
                    + "\nCOMMIT;"
                )
                version = 10
            if version != 10:
                raise Refused("schema_unavailable")

    @staticmethod
    def _refuse_legacy_configuration(db):
        columns = {row[1] for row in db.execute("PRAGMA table_info(configuration)")}
        if "human_issuance" in columns:
            raise Refused("legacy_human_issuance_write_human_approval")

    def observe_policy(
        self, db, policy, *, legacy_approved=False, source_configured=True
    ):
        """Audit configuration and refuse an implicit downgrade from its absence.

        The record supplies no approval policy. A previous requirement only
        requires an explicit source, including an explicit empty policy to turn off.
        """
        section = policy.as_section()
        previous = db.execute(
            "SELECT payload FROM signatures WHERE operation='human_approval_change' ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        prefix = b"aweb.key-holder.human-approval/1\n"
        before = {"require": {}}
        if previous:
            raw = base64.b64decode(previous["payload"], validate=True)
            if not raw.startswith(prefix):
                raise Refused("storage_unavailable")
            before = parse(raw[len(prefix) :])["to"]
        elif legacy_approved:
            before = {"legacy_human_issuance": "approved"}
        if not source_configured and before.get("require"):
            raise Refused("human_approval_source_required")
        if before == section:
            return
        payload = prefix + canonical({"version": 1, "from": before, "to": section})
        self._sign(
            db,
            self._descriptor(db),
            payload,
            operation="human_approval_change",
            actor="operator",
        )

    @contextmanager
    def _connection(self):
        _private(self.directory, 0o700, directory=True)
        database = self.directory / "holder.sqlite"
        _private(database, 0o600)
        # Refuse missing files rather than creating an empty replacement store.
        db = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True, timeout=1)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    def _descriptor(self, db, *, team=None):
        scope = "namespace" if team is None else "team"
        row = db.execute(
            "SELECT * FROM keys WHERE scope=? AND team=? ORDER BY generation DESC LIMIT 1",
            (scope, team or ""),
        ).fetchone()
        if row is None:
            raise Refused("key_unavailable")
        organisation = db.execute("SELECT organisation FROM configuration").fetchone()[
            0
        ]
        return ControllerDescriptor(
            scope,
            organisation,
            row["did_key"],
            row["reference"],
            row["generation"],
            team=team,
        )

    def descriptor(self, *, team=None):
        with self._connection() as db:
            return self._descriptor(db, team=team)

    def create_team_key(self, name):
        # The descriptor validates the actual registry team-name profile.
        root = self.descriptor()
        seed, public_key = generate_keypair()
        descriptor = ControllerDescriptor(
            "team",
            root.domain,
            did_from_public_key(public_key),
            uuid4().hex,
            0,
            team=name,
        )
        with self._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM keys WHERE scope='team' AND team=?", (name,)
            ).fetchone():
                raise Refused("key_already_exists")
            db.execute(
                "INSERT INTO keys VALUES (?, ?, ?, ?, ?, ?)",
                (
                    descriptor.key_reference,
                    "team",
                    name,
                    0,
                    descriptor.did_key,
                    seed,
                ),
            )
        return descriptor

    def sign_controller(self, context, *, actor, before_sign=None):
        """Internal SDK callback after the operation's caller authorization.

        It signs only a real typed SDK context and the current owned key. Human
        issuance cannot use this routine path, regardless of caller identity.
        The audit commits before the signature leaves this method.
        """
        if type(context) is not ControllerSigningContext or type(
            context.request
        ) not in (ControllerRequest, ControllerObjectRequest):
            raise Refused("operation_invalid")
        request = context.request
        if request.operation not in ROUTINE:
            raise Refused("operation_not_served")
        if (
            request.operation == "namespace_id_issue"
            and request.parameters["kind"] == "human"
        ):
            raise Refused("human_approval_required")
        if type(actor) is not str or not actor:
            raise Refused("caller_required")
        with self._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            expected = self._descriptor(db, team=context.controller.team)
            if context.controller != expected:
                raise Refused("controller_mismatch")
            payload = context.signing_bytes()
            signature = self._sign(
                db,
                expected,
                payload,
                operation=request.operation,
                actor=actor,
                before_sign=before_sign,
            )
        return expected.did_key, signature

    async def request(self, registry, request, *, key, actor, check_deadline=None):
        """Send ``request`` to the registry, signed by ``key`` for ``actor``."""
        return await registry.controller_request(
            request,
            controllers={"controller": key},
            signer=lambda context: self.sign_controller(
                context, actor=actor, before_sign=check_deadline
            ),
            before_send=check_deadline,
        )

    def sign_operator(self, context):
        """The operator's own signature for one OPERATOR act on the holder's
        own organisation, with its current root key; audited before it leaves.

        namespace_reset names only the holder's own current key, so a holder
        can make its key the domain's again but never hand the domain to
        another key; the registry accepts it only with exact DNS naming it.
        """
        if (
            type(context) is not ControllerSigningContext
            or type(context.request) is not ControllerRequest
        ):
            raise Refused("operation_invalid")
        request = context.request
        if request.operation not in OPERATOR:
            raise Refused("operation_not_served")
        with self._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            expected = self._descriptor(db)
            if context.controller != expected:
                raise Refused("controller_mismatch")
            if (
                request.operation == "namespace_reset"
                and request.parameters["new_controller_did"] != expected.did_key
            ):
                raise Refused("controller_mismatch")
            signature = self._sign(
                db,
                expected,
                context.signing_bytes(),
                operation=request.operation,
                actor="operator",
            )
        return expected.did_key, signature

    def _sign(
        self,
        db,
        descriptor,
        payload,
        *,
        operation,
        actor,
        approval=None,
        before_sign=None,
    ):
        """Internal effect helper; the caller builds and authorizes the typed act."""
        if descriptor != self._descriptor(db, team=descriptor.team):
            raise Refused("controller_mismatch")
        row = db.execute(
            "SELECT seed FROM keys WHERE reference=?", (descriptor.key_reference,)
        ).fetchone()
        if did_key_from_signing_key(row["seed"]) != descriptor.did_key:
            raise Refused("key_unavailable")
        if before_sign is not None:
            before_sign()
        signature = base64.b64decode(
            sign_message(row["seed"], payload) + "==", validate=True
        )
        self._audit(
            db,
            descriptor,
            payload,
            signature,
            operation=operation,
            actor=actor,
            approval=approval,
        )
        return signature

    def _audit(
        self, db, descriptor, payload, signature, *, operation, actor, approval=None
    ):
        db.execute(
            "INSERT INTO signatures(operation,actor,approval,key,generation,payload,signature,at) VALUES (?,?,?,?,?,?,?,?)",
            (
                operation,
                actor,
                approval,
                descriptor.did_key,
                descriptor.generation,
                base64.b64encode(payload).decode(),
                base64.b64encode(signature).decode(),
                int(time.time()),
            ),
        )

    @staticmethod
    def person_revision(db, person):
        row = db.execute(
            "SELECT value FROM person_revisions WHERE person=?", (person,)
        ).fetchone()
        return row[0] if row else 0

    @staticmethod
    def advance_person(db, person):
        db.execute(
            "INSERT INTO person_revisions VALUES (?,1) ON CONFLICT(person) DO UPDATE SET value=value+1",
            (person,),
        )

    def retire_person(self, person):
        """Withdraw local approval eligibility; keep proofs, nonce and audit history."""
        with self._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT retired_at FROM enrollments WHERE person=?", (person,)
            ).fetchone()
            if row is None:
                raise Refused("enrollment_unknown")
            if row[0] is None:
                self._sign(
                    db,
                    self._descriptor(db),
                    b"aweb.key-holder.retire/1\n" + canonical({"person": person}),
                    operation="retire_person",
                    actor="operator",
                )
                db.execute(
                    "UPDATE enrollments SET active=0,retired_at=? WHERE person=?",
                    (int(time.time()), person),
                )
                self.advance_person(db, person)
            return {"person": person, "state": "retired"}

    def audit(self, *, after=0, limit=1000):
        if after < 0 or not 1 <= limit <= 1000:
            raise Refused("audit_page_invalid")
        with self._connection() as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT * FROM signatures WHERE sequence>? ORDER BY sequence LIMIT ?",
                    (after, limit),
                )
            ]

    def encrypted_backup(self, offline_public_key):
        """Operator command: only ciphertext may leave the holder's storage."""
        public_key = PublicKey(offline_public_key)
        with self._connection() as db, db:
            # One snapshot includes the audit and all private key generations.
            db.execute("BEGIN IMMEDIATE")
            # Serialize the whole snapshot, including every nonce and enrollment.
            return SealedBox(public_key).encrypt(db.serialize())
