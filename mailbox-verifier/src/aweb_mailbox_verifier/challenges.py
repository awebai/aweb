"""The two verifier operations (docs/id-certificates.md, "Mailbox verifier
interface"). A challenge is bound to (issuer, normalised address, request
bytes); only the request's subject key starts or completes it. A correct code
consumes the challenge and its statement is signed and stored in the same
transaction, so a completed challenge always has its statement."""

import asyncio
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from awid.id_certificate_request import key_fingerprint, parse_id_certificate_request
from awid.id_certificates import IDCertificateError, _decode_b64
from awid.log import canonical_server_origin
from awid.mailbox_verification import build_mailbox_statement, normalise_mailbox_address
from awid.signing import sign_bytes
from awid.team_server_record import canonical_team_server_url

from .mail import MailUnavailable
from .store import Unavailable

CODE_DIGITS = 12
CHALLENGE_LIFETIME = timedelta(minutes=15)
STATEMENT_LIFETIME = timedelta(hours=24)
TRIES = 5
HOUR = 3600
DAY = 24 * HOUR
# (kind, the columns that scope the count, window seconds, limit)
MAIL_LIMITS = (
    (("address",), HOUR, 5),
    (("subject_key",), HOUR, 5),
    (("client",), HOUR, 20),
)
WRONG_CODE_LIMIT = (("address", "subject_key"), DAY, 10)


class Refused(Exception):
    def __init__(self, status, code, **fields):
        super().__init__(code)
        self.status = status
        self.code = code
        self.fields = fields


def malformed():
    return Refused(400, "malformed")


def request_invalid():
    return Refused(400, "request_invalid")


def possession_unproved():
    return Refused(401, "possession_unproved")


def unavailable():
    return Refused(503, "unavailable")


def _code_hash(challenge_id, code):
    return hashlib.sha256(f"{challenge_id}\n{code}".encode()).digest()


def _closed(body, *fields):
    if type(body) is not dict or set(body) != set(fields):
        raise malformed()
    if not all(type(body[field]) is str for field in fields):
        raise malformed()
    return body


def _request(encoded):
    if "=" in encoded:
        raise request_invalid()
    try:
        raw = _decode_b64(encoded)
        asked = parse_id_certificate_request(raw)["request"]
    except (IDCertificateError, ValueError):
        raise request_invalid() from None
    if asked["operation"] != "issue" or asked["kind"] != "human":
        raise request_invalid()
    return raw, asked


def _issuer(issuer):
    try:
        canonical = canonical_server_origin(issuer)
    except ValueError:
        raise request_invalid() from None
    if canonical != issuer:
        raise request_invalid()
    return issuer


class Verifier:
    def __init__(self, store, *, base_url, relay, now=None):
        canonical, audience = canonical_team_server_url(base_url)
        if canonical != base_url:
            raise ValueError("base_url is not a canonical base URL")
        self.store = store
        self.base_url = base_url
        self.audience = audience
        self.prefix = base_url[len(audience) :]
        self.relay = relay
        self.now = now or (lambda: datetime.now(UTC).replace(microsecond=0))

    def _counted(self, db, kind, scope, values, window, limit, at):
        clause = " AND ".join(f"{column} = ?" for column in scope)
        count, oldest = db.execute(
            f"SELECT count(*), min(at) FROM events WHERE kind = ? AND {clause} AND at > ?",
            (kind, *(values[column] for column in scope), at - window),
        ).fetchone()
        if count >= limit:
            raise Refused(429, "throttled", retry_after=max(1, oldest + window - at))

    async def start(self, key, body, client):
        body = _closed(body, "issuer", "address", "request")
        raw, asked = _request(body["request"])
        try:
            address = normalise_mailbox_address(body["address"])
        except IDCertificateError:
            raise request_invalid() from None
        issuer = _issuer(body["issuer"])
        if key != asked["subject_key"]:
            raise possession_unproved()
        now = self.now()
        at = int(now.timestamp())
        challenge_id = str(uuid.uuid4())
        code = f"{secrets.randbelow(10**CODE_DIGITS):0{CODE_DIGITS}d}"
        expires_at = now + CHALLENGE_LIFETIME
        values = {"address": address, "subject_key": key, "client": client}
        try:
            with self.store.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                for scope, window, limit in MAIL_LIMITS:
                    self._counted(db, "mail", scope, values, window, limit, at)
                db.execute(
                    "INSERT INTO events VALUES ('mail', ?, ?, ?, ?)",
                    (address, key, client, at),
                )
                db.execute(
                    "INSERT INTO challenges (id, issuer, address, request, subject_key,"
                    " code_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        challenge_id,
                        issuer,
                        address,
                        raw,
                        key,
                        _code_hash(challenge_id, code),
                        int(expires_at.timestamp()),
                    ),
                )
                db.commit()
        except Unavailable as error:
            raise unavailable() from error
        try:
            await asyncio.to_thread(
                self.relay.send,
                to=address,
                issuer=issuer,
                code=code,
                fingerprint=key_fingerprint(key),
            )
        except MailUnavailable as error:
            try:
                with self.store.connection() as db:
                    db.execute("DELETE FROM challenges WHERE id = ?", (challenge_id,))
                    db.commit()
            except Unavailable:
                pass
            raise unavailable() from error
        return {
            "challenge_id": challenge_id,
            "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "code_digits": CODE_DIGITS,
        }

    async def complete(self, challenge_id, key, body):
        try:
            if str(uuid.UUID(challenge_id)) != challenge_id:
                raise ValueError
        except ValueError:
            raise malformed() from None
        code = _closed(body, "code")["code"]
        now = self.now()
        at = int(now.timestamp())
        try:
            with self.store.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT * FROM challenges WHERE id = ?", (challenge_id,)
                ).fetchone()
                if row is None:
                    raise Refused(404, "challenge_unknown")
                if key != row["subject_key"]:
                    raise possession_unproved()
                correct = hmac.compare_digest(
                    row["code_hash"], _code_hash(challenge_id, code)
                )
                if row["state"] == "consumed" and correct:
                    # The original bytes, to the same key with the same
                    # code: nothing is signed, so no limit applies.
                    return bytes(row["statement"])
                values = {"address": row["address"], "subject_key": key}
                scope, window, limit = WRONG_CODE_LIMIT
                self._counted(db, "wrong_code", scope, values, window, limit, at)
                if row["state"] == "exhausted":
                    raise Refused(410, "attempts_exhausted")
                if row["state"] == "consumed":
                    self._wrong(db, row, at)
                    db.commit()
                    raise Refused(409, "code_wrong", attempts_left=0)
                if at >= row["expires_at"]:
                    raise Refused(410, "challenge_expired")
                if not correct:
                    tries = row["tries"] + 1
                    self._wrong(db, row, at)
                    state = "exhausted" if tries >= TRIES else "open"
                    db.execute(
                        "UPDATE challenges SET tries = ?, state = ? WHERE id = ?",
                        (tries, state, challenge_id),
                    )
                    db.commit()
                    if state == "exhausted":
                        raise Refused(410, "attempts_exhausted")
                    raise Refused(409, "code_wrong", attempts_left=TRIES - tries)
                statement = await self._sign(db, row, now)
                db.execute(
                    "UPDATE challenges SET state = 'consumed', statement = ?,"
                    " statement_expires_at = ? WHERE id = ?",
                    (
                        statement,
                        int((now + STATEMENT_LIFETIME).timestamp()),
                        challenge_id,
                    ),
                )
                db.commit()
                return statement
        except Unavailable as error:
            raise unavailable() from error

    def _wrong(self, db, row, at):
        db.execute(
            "INSERT INTO events VALUES ('wrong_code', ?, ?, '', ?)",
            (row["address"], row["subject_key"], at),
        )

    async def _sign(self, db, row, now):
        did_key, seed = db.execute("SELECT did_key, seed FROM statement_key").fetchone()
        return await build_mailbox_statement(
            verifier=self.base_url,
            audience=row["issuer"],
            request=bytes(row["request"]),
            address=row["address"],
            verified_at=now,
            expires_at=now + STATEMENT_LIFETIME,
            signer=lambda payload: (
                did_key,
                sign_bytes(key=bytes(seed), payload=payload),
            ),
        )
