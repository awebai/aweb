"""Team admission requests: a member's machine asks for an agent of theirs to
join a team whose key its owner holds, or an agent that did to leave it, and
the holder of that key answers.

The service carries both, signed by who asks and by the team's key, and
decides neither: it only refuses what no holder could admit.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from datetime import UTC, datetime, timedelta

from awid.dns_auth import enforce_timestamp_skew
from awid.id_certificates import (
    IDCertificateError,
    decode_id_chain_header,
    verify_id_chain,
)
from awid.registry import MalformedIDStatusError
from awid.signing import verify_did_key_signature
from awid.team_certificate import (
    TeamCertificateError,
    TeamCertificateStanding,
    verify_team_certificate_claims,
)
from awid.utc_timestamps import parse_zoned_timestamp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aweb.application_state import application_registry_client
from aweb.deps import get_db
from aweb.routes.service_registration import _public_service_url, _service_base
from aweb.team_auth import certificate_refusal
from aweb.team_registry import certificate_status_standings, resolve_team_key

router = APIRouter(prefix="/v1/teams/admission-requests", tags=["team-admission"])

# What each signature covers opens with its own type, so that it reads as no
# other statement of the same key.
REQUEST_TYPE = b"aweb.team-admission-request/1\n"
LEAVE_TYPE = b"aweb.team-leave-request/1\n"
LIST_TYPE = b"aweb.team-admission-list/1\n"
ANSWER_TYPE = b"aweb.team-admission-answer/1\n"

REQUEST_LIFE = timedelta(seconds=60)
# A machine's clock may be this far from the service's.
REQUEST_SKEW = timedelta(seconds=30)
# An answer is kept this long after its request ended.
ANSWER_KEPT = timedelta(hours=1)
MAX_REQUEST_BYTES = 131072
MAX_LISTED = 100


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Team(_Closed):
    namespace: str
    name: str
    did_key: str
    registry_url: str
    server_url: str


class _Machine(_Closed):
    id: str
    did_key: str
    domain: str
    registry_url: str


class _Agent(_Closed):
    did_key: str = Field(max_length=256)
    name: str
    id_chain: str


class _Request(_Closed):
    made_at: str
    ends_at: str
    team: _Team
    person: str
    machine: _Machine
    agent: _Agent
    membership: str


class _Leave(_Closed):
    made_at: str
    ends_at: str
    team: _Team
    certificate: str


class _SignedRequest(_Closed):
    request: str | None = None
    leave: str | None = None
    signature: str


class _List(_Closed):
    team_id: str
    service_url: str
    holder: str = Field(min_length=1, max_length=64)
    made_at: str


class _Answer(_Closed):
    team_id: str
    service_url: str
    request_sha256: str
    certificate: str | None = None
    refused: dict[str, str] | None = None


class SignedAnswer(_Closed):
    answer: str = Field(max_length=65536)
    signature: str


class HolderRequest(_Closed):
    statement: str
    signature: str
    answers: list[SignedAnswer] = Field(default=[], max_length=MAX_LISTED)


class AskResponse(BaseModel):
    # The holder's signed answer; None while the request waits for it.
    answer: SignedAnswer | None = None
    ends_at: str
    # What the holder calls itself; None when none has ever asked.
    holder: str | None = None


class HolderResponse(BaseModel):
    # Each request as its machine signed it, oldest first.
    requests: list[str]


def _refuse(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status, detail={"code": code, "message": message})


def _malformed(what: str) -> HTTPException:
    return _refuse(422, "validation_error", f"The {what} is malformed.")


def _read(model: type[_Closed], text: str | bytes, what: str):
    try:
        return model.model_validate_json(text)
    except ValidationError:
        raise _malformed(what) from None


def _verify(did_key: str, opens: bytes, text: str, signature: str, what: str) -> None:
    try:
        verify_did_key_signature(
            did_key=did_key, payload=opens + text.encode(), signature_b64=signature
        )
    except ValueError:
        raise _refuse(
            403, "invalid_signature", f"The {what}'s signature did not verify."
        ) from None


def _check_times(request: _Request | _Leave, now: datetime) -> datetime:
    """When request ends. A request whose times its machine's clock got wrong
    is refused as that, since no holder would ever answer it."""
    try:
        made = parse_zoned_timestamp(request.made_at)
        ends = parse_zoned_timestamp(request.ends_at)
    except ValueError:
        raise _malformed("request") from None
    if not made < ends <= made + REQUEST_LIFE:
        raise _malformed("request")
    if abs(now - made) > REQUEST_SKEW:
        raise _refuse(
            422,
            "clock_wrong",
            "This computer's clock is wrong. Set it, then try again.",
        )
    return ends


async def _check_membership(
    header: str, team_id: str, team_did_key: str, registry, *, scope: str
) -> str:
    """The key of the member whose certificate header is, which must be the
    team's, of scope, and current."""
    try:
        claims = json.loads(base64.b64decode(header, validate=True))
        member_did_key = claims["member_did_key"]
        checked = verify_team_certificate_claims(
            header, subject_did_key=member_did_key, team_did_key=team_did_key
        ).claims
    except TeamCertificateError as exc:
        raise certificate_refusal(exc) from exc
    except (binascii.Error, ValueError, KeyError, TypeError):
        raise _malformed("request's membership") from None
    if checked["team_id"] != team_id or checked.get("identity_scope") != scope:
        raise _refuse(
            403, "not_a_member", f"The request's certificate is not {team_id}'s."
        )
    certificate_id = checked["certificate_id"]
    standing = (
        await certificate_status_standings(registry, team_id, {certificate_id})
    )[certificate_id]
    if standing is None:
        raise _refuse(
            503, "registry_unavailable", "The team's registry could not be read."
        )
    if standing is not TeamCertificateStanding.ACTIVE:
        raise _refuse(
            403, "not_a_member", f"The request's certificate in {team_id} has ended."
        )
    return member_did_key


def _handed_back(membership: str) -> str:
    """The certificate that a person's membership, handed back to their
    machine, holds."""
    try:
        return json.loads(base64.b64decode(membership, validate=True))["certificate"]
    except (binascii.Error, ValueError, KeyError, TypeError):
        raise _malformed("request's membership") from None


async def _check_machine(request: _Request, member_did_key: str, registry) -> None:
    """Require the agent to be the machine's own, and the machine directly
    under the member."""
    machine = request.machine
    try:
        bundle = decode_id_chain_header(request.agent.id_chain)
    except IDCertificateError:
        raise _malformed("request's ID chain") from None
    chain = [signed["certificate"] for signed in bundle["certificates"]]
    under = {"kind": "identity", "id": request.person}
    if (
        len(chain) < 3
        or chain[-1]["id"] != request.agent.did_key
        or chain[-1]["issuer_key"] != machine.did_key
        or chain[-2]["id"] != machine.id
        or chain[-2]["parent"] != under
    ):
        raise _refuse(
            403, "not_the_members_agent", "The agent is not a machine's of the member."
        )
    unreadable = _refuse(
        503, "registry_unavailable", "The member's registry could not be read."
    )
    for carried, subject, kind in (
        (bundle, {"id": chain[-1]["id"], "did_key": chain[-1]["id"]}, "agent"),
        (None, {"id": request.person, "did_key": member_did_key}, "human"),
    ):
        try:
            evidence = await registry.id_chain_evidence(
                carried, subject, domain=machine.domain
            )
        except MalformedIDStatusError:
            raise unreadable from None
        result = verify_id_chain(
            carried, subject=subject, evidence=evidence, domain=machine.domain
        )
        if result["outcome"] == "unavailable":
            raise unreadable
        if (
            result["identity_valid"] is not True
            or result["kind"] != kind
            or result["human_id"] != request.person
        ):
            raise _refuse(
                403,
                "not_the_members_agent",
                f"The member's agent could not be verified: {result['reason']}.",
            )


@router.post("", response_model=AskResponse)
async def ask(request: Request, db=Depends(get_db)) -> AskResponse:
    """POST /v1/teams/admission-requests: keep a signed request, the exact
    body, until its holder answers; the same body again reads the answer."""
    raw = await request.body()
    if len(raw) > MAX_REQUEST_BYTES:
        raise _malformed("request")
    signed = _read(_SignedRequest, raw, "request")
    asked: _Request | _Leave
    if signed.request is not None and signed.leave is None:
        text, asked = signed.request, _read(_Request, signed.request, "request")
    elif signed.leave is not None and signed.request is None:
        text, asked = signed.leave, _read(_Leave, signed.leave, "request")
    else:
        raise _malformed("request")
    team_id = f"{asked.team.name}:{asked.team.namespace}"
    digest = hashlib.sha256(raw).hexdigest()
    aweb = db.get_manager("aweb")

    team = await aweb.fetch_one(
        "SELECT key_holder_name FROM {{tables.teams}} WHERE team_id = $1", team_id
    )
    if team is None:
        raise _refuse(404, "team_not_found", f"This service has no team {team_id}.")
    kept = await aweb.fetch_one(
        """
        SELECT answer, ends_at FROM {{tables.team_admission_requests}}
        WHERE team_id = $1 AND request_sha256 = $2
        """,
        team_id,
        digest,
    )
    if kept is None:
        if isinstance(asked, _Request):
            _verify(
                asked.machine.did_key, REQUEST_TYPE, text, signed.signature, "request"
            )
        now = datetime.now(UTC)
        ends = _check_times(asked, now)
        here = _service_base(request, _public_service_url(request))
        if asked.team.server_url.rstrip("/") != here:
            raise _refuse(
                422,
                "service_url_mismatch",
                f"The request names another service than {here}.",
            )
        team_did_key = await resolve_team_key(request, team_id, db=aweb)
        if not team_did_key or asked.team.did_key != team_did_key:
            raise _refuse(
                403,
                "team_key_mismatch",
                f"The request names another key for {team_id}.",
            )
        registry = application_registry_client(request.app.state)
        if isinstance(asked, _Request):
            member = await _check_membership(
                _handed_back(asked.membership),
                team_id,
                team_did_key,
                registry,
                scope="global",
            )
            await _check_machine(asked, member, registry)
            agent = asked.agent.did_key
        else:
            # Its own certificate says whose key an agent leaves with.
            agent = await _check_membership(
                asked.certificate, team_id, team_did_key, registry, scope="local"
            )
            _verify(agent, LEAVE_TYPE, text, signed.signature, "request")
        await aweb.execute(
            "DELETE FROM {{tables.team_admission_requests}} WHERE ends_at < $1",
            now - ANSWER_KEPT,
        )
        await aweb.execute(
            """
            INSERT INTO {{tables.team_admission_requests}}
                (team_id, agent_did_key, request_sha256, request, ends_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (team_id, agent_did_key) DO UPDATE
            SET request_sha256 = EXCLUDED.request_sha256,
                request = EXCLUDED.request,
                ends_at = EXCLUDED.ends_at,
                answer = NULL
            """,
            team_id,
            agent,
            digest,
            raw.decode(),
            ends,
        )
    answer = kept["answer"] if kept is not None else None
    return AskResponse(
        answer=SignedAnswer.model_validate_json(answer) if answer else None,
        ends_at=asked.ends_at,
        holder=team["key_holder_name"],
    )


@router.post("/holder", response_model=HolderResponse)
async def hold(
    body: HolderRequest, request: Request, db=Depends(get_db)
) -> HolderResponse:
    """POST /v1/teams/admission-requests/holder: the holder of a team's key
    gives its answers and takes the requests that wait for one."""
    listed = _read(_List, body.statement, "list")
    service_url = _public_service_url(request)
    if listed.service_url != service_url:
        raise _refuse(
            422,
            "service_url_mismatch",
            f"The list names another service than {service_url}.",
        )
    try:
        enforce_timestamp_skew(listed.made_at, max_delta_seconds=60)
    except HTTPException as exc:
        raise _refuse(
            422, "clock_wrong", "The list is dated too far from the service's time."
        ) from exc
    aweb = db.get_manager("aweb")

    def check(team_did_key: str) -> None:
        _verify(team_did_key, LIST_TYPE, body.statement, body.signature, "list")

    team_did_key = await resolve_team_key(
        request, listed.team_id, db=aweb, check_key=check
    )
    if not team_did_key:
        raise _refuse(
            404, "team_not_found", f"This service has no team {listed.team_id}."
        )
    answers = []
    for signed in body.answers:
        _verify(team_did_key, ANSWER_TYPE, signed.answer, signed.signature, "answer")
        answer = _read(_Answer, signed.answer, "answer")
        if answer.team_id != listed.team_id or answer.service_url != service_url:
            raise _malformed("answer")
        answers.append((answer.request_sha256, signed.model_dump_json()))
    for request_sha256, answer in answers:
        await aweb.execute(
            """
            UPDATE {{tables.team_admission_requests}} SET answer = $3
            WHERE team_id = $1 AND request_sha256 = $2 AND answer IS NULL
            """,
            listed.team_id,
            request_sha256,
            answer,
        )
    await aweb.execute(
        """
        UPDATE {{tables.teams}} SET key_holder_name = $2
        WHERE team_id = $1 AND key_holder_name IS DISTINCT FROM $2
        """,
        listed.team_id,
        listed.holder,
    )
    rows = await aweb.fetch_all(
        """
        SELECT request FROM {{tables.team_admission_requests}}
        WHERE team_id = $1 AND answer IS NULL AND ends_at > now()
        ORDER BY ends_at LIMIT $2
        """,
        listed.team_id,
        MAX_LISTED,
    )
    return HolderResponse(requests=[row["request"] for row in rows])
