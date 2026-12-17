"""Private bridge to the native admission policy worker.

Only the operator starts this subprocess. The pipe is inherited, never
listened on, and its operation list is narrower than the operator CLI.
"""

import asyncio
import base64
import re
import signal
import sys
from datetime import UTC, datetime, timedelta
from functools import partial
from uuid import uuid4

from approval_service.canonical import InvalidJSON, canonical, parse
from approval_service.verify import Refused as ApprovalRefused
from awid.controller_signing import (
    ControllerSigningError,
    parse_controller_object,
    parse_controller_request,
    sign_controller_object,
)
from awid.did import public_key_from_did
from awid.registry import RegistryError
from awid.team_certificate import check_team_certificate, decode_team_certificate
from awid.team_server_record import canonical_team_server_url

from .keys import Refused, _private


def utc_now():
    return datetime.now(UTC)


def timestamp():
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


class AdmissionDeadline:
    def __init__(self, value):
        if not isinstance(value, str):
            raise Refused("request_invalid")
        try:
            self.expires = datetime.fromisoformat(value)
        except ValueError as error:
            raise Refused("request_invalid") from error
        if self.expires.utcoffset() != timedelta(0):
            raise Refused("request_invalid")
        self.loop = asyncio.get_running_loop()
        self.cutoff = self.loop.time() + (self.expires - utc_now()).total_seconds()

    def check(self):
        # The original wall-clock expiry cannot move forward. A backwards
        # clock adjustment cannot refill the elapsed monotonic budget either.
        if utc_now() >= self.expires or self.loop.time() >= self.cutoff:
            raise Refused("request_expired")


class Admission:
    def __init__(self, store, registry, *, team, service, holder):
        self.store = store
        self.registry = registry
        self.controller = store.descriptor(team=team)
        if self.controller.scope != "team" or not holder or len(holder) > 64:
            raise Refused("request_invalid")
        self.team_id = f"{team}:{self.controller.domain}"
        self.base, self.origin = canonical_team_server_url(service)
        self.holder = holder

    async def registry_call(self, operation, *, check_deadline=None, **params):
        request = parse_controller_request(
            {
                "operation": operation,
                "domain": self.controller.domain,
                "name": self.controller.team,
                **params,
            }
        )
        return await self.registry.controller_request(
            request,
            controllers={"controller": self.controller},
            signer=partial(self.signer, check_deadline=check_deadline),
            before_send=check_deadline,
        )

    def signer(self, context, *, check_deadline=None):
        return self.store.sign_controller(
            context, actor="admission-worker", before_sign=check_deadline
        )

    def _queue_signature(self, kind, text, *, actor, check_deadline):
        with self.store._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            signature = self.store._sign(
                db,
                self.controller,
                f"aweb.team-admission-{kind}/1\n{text}".encode(),
                operation=f"team_admission_{kind}",
                actor=actor,
                before_sign=check_deadline,
            )
        return base64.b64encode(signature).decode().rstrip("=")

    async def call(self, operation, params, *, check_deadline):
        if operation == "team_read" and params is None:
            return await self.registry_call(operation, check_deadline=check_deadline)
        if operation == "certificate_list" and params is None:
            cursor = None
            certificates = []
            for _ in range(500):
                page = await self.registry_call(
                    operation,
                    check_deadline=check_deadline,
                    limit=200,
                    **({"cursor": cursor} if cursor else {}),
                )
                certificates.extend(page["certificates"])
                if not page["has_more"]:
                    return certificates
                next_cursor = page.get("next_cursor")
                if not next_cursor or cursor == next_cursor:
                    break
                cursor = next_cursor
            raise Refused("certificate_list_incomplete")
        if operation == "admission_list" and params is None:
            statement = canonical(
                {
                    "team_id": self.team_id,
                    "service_url": self.origin,
                    "holder": self.holder,
                    "made_at": timestamp(),
                }
            ).decode()
            return {
                "statement": statement,
                "signature": self._queue_signature(
                    "list",
                    statement,
                    actor="admission-worker",
                    check_deadline=check_deadline,
                ),
            }
        if not isinstance(params, dict):
            raise Refused("request_invalid")
        if operation == "certificate_issue" and set(params) == {
            "member_did_key",
            "alias",
        }:
            request = parse_controller_object(
                {
                    "operation": "team_certificate_issue",
                    "domain": self.controller.domain,
                    "name": self.controller.team,
                    "certificate": {
                        "version": 1,
                        "certificate_id": str(uuid4()),
                        "team_id": self.team_id,
                        "team_did_key": self.controller.did_key,
                        "identity_scope": "local",
                        "issued_at": timestamp(),
                        **params,
                    },
                }
            )
            return await sign_controller_object(
                request,
                controller=self.controller,
                signer=partial(self.signer, check_deadline=check_deadline),
            )
        if operation == "certificate_register" and set(params) == {
            "encoded_certificate"
        }:
            header = params["encoded_certificate"]
            self.local_certificate(header)
            return await self.registry_call(
                operation, check_deadline=check_deadline, certificate=header
            )
        if operation == "certificate_revoke" and set(params) == {"certificate"}:
            cert = self.local_certificate(params["certificate"])
            try:
                return await self.registry_call(
                    operation,
                    check_deadline=check_deadline,
                    certificate_id=cert["certificate_id"],
                )
            except RegistryError as error:
                if (
                    error.status_code == 409
                    and error.detail == "Certificate already revoked"
                ):
                    return {"status": "already_revoked"}
                raise
        if operation == "admission_answer" and set(params) == {"answer", "requester"}:
            return self.answer(params["answer"], params["requester"], check_deadline)
        raise Refused("operation_not_served")

    def local_certificate(self, header):
        certificate = decode_team_certificate(header)
        if (
            certificate["team_id"] != self.team_id
            or certificate["team_did_key"] != self.controller.did_key
            or certificate.get("identity_scope", certificate.get("lifetime")) != "local"
        ):
            raise Refused("controller_mismatch")
        check_team_certificate(
            header,
            subject_did_key=certificate["member_did_key"],
            team_did_key=self.controller.did_key,
            revoked_certificate_ids=(),
            registered_certificate_ids=None,
        )
        return certificate

    def answer(self, text, requester, check_deadline):
        if not isinstance(text, str) or len(text.encode()) > 65536:
            raise Refused("request_invalid")
        public_key_from_did(requester)
        answer = parse(text.encode())
        required = {"team_id", "service_url", "request_sha256"}
        if (
            not isinstance(answer, dict)
            or set(answer)
            not in (required, required | {"certificate"}, required | {"refused"})
            or answer["team_id"] != self.team_id
            or answer["service_url"] != self.origin
            or not isinstance(answer["request_sha256"], str)
            or not re.fullmatch("[0-9a-f]{64}", answer["request_sha256"])
        ):
            raise Refused("request_invalid")
        if "certificate" in answer:
            self.local_certificate(answer["certificate"])
        if "refused" in answer and (
            not isinstance(answer["refused"], dict)
            or set(answer["refused"]) != {"code", "message"}
            or not all(isinstance(value, str) for value in answer["refused"].values())
        ):
            raise Refused("request_invalid")
        return {
            "answer": text,
            "signature": self._queue_signature(
                "answer", text, actor=requester, check_deadline=check_deadline
            ),
        }

    async def dispatch(self, request, check_policy):
        if not isinstance(request, dict) or set(request) != {
            "operation",
            "parameters",
            "deadline",
        }:
            raise Refused("request_invalid")
        deadline = AdmissionDeadline(request["deadline"])
        deadline.check()
        try:
            async with asyncio.timeout_at(deadline.cutoff):
                check_policy()
                deadline.check()
                result = await self.call(
                    request["operation"],
                    request["parameters"],
                    check_deadline=deadline.check,
                )
                deadline.check()
                return result
        except TimeoutError as error:
            raise Refused("request_expired") from error

    async def run(self, aweb, journal, check_policy):
        if not aweb.is_absolute():
            raise Refused("worker_path_not_absolute")
        journal.mkdir(mode=0o700, exist_ok=True)
        _private(journal, 0o700, directory=True)
        worker = await asyncio.create_subprocess_exec(
            aweb,
            "protected-admission-worker",
            "--state",
            str(journal),
            "--team-id",
            self.team_id,
            "--controller",
            self.controller.did_key,
            "--registry-origin",
            self.registry.registry_url,
            "--service-base",
            self.base,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            limit=256 * 1024,
        )
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        loop.add_signal_handler(signal.SIGTERM, task.cancel)
        try:
            while line := await worker.stdout.readline():
                try:
                    result = await self.dispatch(parse(line), check_policy)
                    reply = {"result": result}
                except (ApprovalRefused, ControllerSigningError) as error:
                    reply = {"error": error.code}
                except (RegistryError, InvalidJSON, ValueError) as error:
                    print(
                        f"protected admission: {type(error).__name__}", file=sys.stderr
                    )
                    reply = {"error": "operation_failed"}
                worker.stdin.write(canonical(reply) + b"\n")
                await worker.stdin.drain()
            if await worker.wait() != 0:
                raise Refused("worker_failed")
        except asyncio.CancelledError:
            return
        finally:
            loop.remove_signal_handler(signal.SIGTERM)
            if worker.returncode is None:
                worker.terminate()
                await worker.wait()
