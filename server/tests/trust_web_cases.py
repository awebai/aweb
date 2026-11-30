"""The trust-web model's cases, and the runner that executes them for real.

The cases are ``docs/vectors/trust-web-cases-v1.json`` (format
``aweb.trust-web-cases/1``, specified in docs/vectors/README.md). A case is
written in the vocabulary of the experimental Lean model in
``docs/spec/trust-model``: a setup of model acts, one act by one party, the
expected decision (allowed, or refused because one named premise fails) and
predicates over the model's record that prove the effect or its absence.

The runner owns the other side, which the model does not describe:

* how each model act is performed through signed public routes of a real AWID
  registry and a real aweb server (``World``), including the wire
  prerequisites the model has no act for: namespace and team creation by the
  namespace controller, did:aw registration, and the member's connection to
  its team's server;
* how each predicate is read back from committed evidence (``World.observe``);
* which wire refusal each model premise corresponds to (``REFUSALS``).

The model assumes one current record that everyone sees at once. Every
reading here therefore goes to the authority itself, never through a cache:
identity status by a direct ``POST /v1/id-certificates/status`` judged by the
real chain verifier at age zero, team certificates by the uncached exact
status route, and a grant by a request signed with its own session key, which
the server judges at that moment.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from awid.did import did_key_from_signing_key
from awid.id_certificates import (
    IDChainEvidence,
    id_certificate_signing_bytes,
    verify_id_chain,
)
from awid.registry import RegistryClient
from awid.registry_types import RegistryError
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, running_registry
from nacl.signing import SigningKey
import pytest_asyncio
from redis.asyncio import Redis

from aweb.testing import running_server
from test_messages_http import (
    _encode_certificate,
    _make_certificate,
    _signed_team_headers,
)

# The hand-authored seed cases, format 1: kept for the format's own tests.
V1_CORPUS_PATH = (
    Path(__file__).resolve().parents[2] / "docs/vectors/trust-web-cases-v1.json"
)
V1_CORPUS = json.loads(V1_CORPUS_PATH.read_text())
FORMAT = "aweb.trust-web-cases/1"
# The cases emitted by the model (lake exe trust-web-cases), format 3: the gate.
CORPUS_PATH = (
    Path(__file__).resolve().parents[2] / "docs/vectors/trust-web-cases-model-v3.json"
)
CORPUS = json.loads(CORPUS_PATH.read_text())
FORMAT_3 = "aweb.trust-web-cases/3"
ADMISSIONS = {"creatorChain", "implicitLocal"}
PROPAGATIONS = {"after", "immediate"}

# ---------------------------------------------------------------------------
# The format
# ---------------------------------------------------------------------------


class CaseFormatError(ValueError):
    """The case file is not a valid aweb.trust-web-cases/1 or /3 document."""


def _refuse(where: str, message: str) -> None:
    raise CaseFormatError(f"{where}: {message}")


def _fields(value: Any, expected: set[str], where: str) -> None:
    if type(value) is not dict or set(value) != expected:
        got = sorted(value) if type(value) is dict else type(value).__name__
        _refuse(where, f"fields {got} are not {sorted(expected)}")


def _symbol(value: Any, where: str) -> None:
    if type(value) is not str or not value:
        _refuse(where, f"{value!r} is not a symbol (a non-empty string)")


def _kind(value: Any, where: str) -> None:
    if value not in ("person", "agent"):
        _refuse(where, f"kind {value!r} is not person or agent")


def _team(value: Any, where: str) -> None:
    """The model's Team: "admin" or {"named": n}."""
    if value == "admin":
        return
    _fields(value, {"named"}, where)
    if type(value["named"]) is not int or value["named"] < 0:
        _refuse(where, f"team number {value['named']!r} is not a natural number")


def _issuer(value: Any, where: str) -> None:
    if value == "root":
        return
    _fields(value, {"member"}, where)
    _symbol(value["member"], f"{where} member")


def _record(spec: dict[str, Callable[[Any, str], None]]):
    def check(value: Any, where: str) -> None:
        _fields(value, set(spec), where)
        for name, field_check in spec.items():
            field_check(value[name], f"{where} {name}")

    return check


def _bool(value: Any, where: str) -> None:
    if type(value) is not bool:
        _refuse(where, f"{value!r} is not a boolean")


_cert = _record({"org": _symbol, "subject": _symbol, "kind": _kind, "issuer": _issuer})
_membership = _record({"org": _symbol, "team": _team, "member": _symbol})
_grant = _record(
    {
        "session": _symbol,
        "subject": _symbol,
        "org": _symbol,
        "team": _team,
        "maySend": _bool,
    }
)
_invite = _record({"token": _symbol, "org": _symbol, "team": _team})


def _evidence(value: Any, where: str) -> None:
    """The model's Evidence: "none", "registered" or {"carried": cert}."""
    if value in ("none", "registered"):
        return
    _fields(value, {"carried"}, where)
    _cert(value["carried"], f"{where} carried")


_team_of = _record({"org": _symbol, "team": _team})


def _org_key(value: Any, where: str) -> None:
    """The model's OrgKey: {"root": org} or {"team": {"org", "team"}}."""
    if type(value) is not dict or len(value) != 1:
        _refuse(where, f"{value!r} is not an organisation key")
    [(form, inner)] = value.items()
    if form == "root":
        _symbol(inner, f"{where} root")
    elif form == "team":
        _team_of(inner, f"{where} team")
    else:
        _refuse(where, f"{form!r} is not an organisation key")


PARTY_FORMS: dict[str, Callable[[Any, str], None]] = {
    "dns": _symbol,
    "controller": _org_key,
    "id": _symbol,
    "session": _symbol,
    "bearer": _symbol,
}

# Every constructor of the model's Step (TrustWeb/Model.lean) and its arguments.
ACT_ARGS: dict[str, dict[str, Callable[[Any, str], None]]] = {
    "createOrg": {"org": _symbol},
    "replaceRoot": {"org": _symbol},
    "readmitByRoot": {"subject": _symbol},
    "readmitByParent": {"subject": _symbol},
    "release": {"key": _org_key},
    "entrust": {"key": _org_key},
    "registerByRoot": {"cert": _cert},
    "registerByParent": {"cert": _cert},
    "revokeSelf": {"subject": _symbol},
    "revokeChild": {"subject": _symbol},
    "revokeByOrg": {"subject": _symbol},
    "admit": {"membership": _membership},
    "admitAdmin": {"membership": _membership},
    "remove": {"membership": _membership},
    "leave": {"membership": _membership},
    "invite": {"invite": _invite},
    "redeem": {"invite": _invite, "member": _symbol},
    "accept": {"membership": _membership, "evidence": _evidence},
    "mintGrant": {"grant": _grant},
    "revokeGrant": {"grant": _grant},
    "sendOwn": {},
    "sendGrant": {"session": _symbol},
}


def _issued_by(args: dict) -> dict | None:
    issuer = args["cert"]["issuer"]
    return None if issuer == "root" else {"id": issuer["member"]}


# Where a constructor builds its party from its arguments, the party a case
# names must be exactly that one: anything else is a different act.
FIXED_PARTY: dict[str, Callable[[dict], dict | None]] = {
    "createOrg": lambda args: {"dns": args["org"]},
    "replaceRoot": lambda args: {"dns": args["org"]},
    "entrust": lambda args: {"controller": args["key"]},
    "registerByParent": _issued_by,
    "revokeSelf": lambda args: {"id": args["subject"]},
    "leave": lambda args: {"id": args["membership"]["member"]},
    "redeem": lambda args: {"bearer": args["invite"]["token"]},
    "mintGrant": lambda args: {"id": args["grant"]["subject"]},
    "revokeGrant": lambda args: {"id": args["grant"]["subject"]},
    "sendGrant": lambda args: {"session": args["session"]},
}

# The premises a refusal may name, per constructor. Until the model names every
# premise of Step, only premises that are a definition of the model are
# nameable (agreed with the model's author, aweb-adyz).
PREMISES = {
    "registerByRoot": {"Authorised", "Fresh"},
    "registerByParent": {"Fresh", "Valid", "MayIssue"},
    "revokeChild": {"Valid"},
    "revokeByOrg": {"Authorised"},
    "readmitByRoot": {"Authorised"},
    "readmitByParent": {"Valid"},
    "release": {"Authorised"},
    "admit": {"Authorised", "OneTeamIfLocal"},
    "admitAdmin": {"Valid", "Authorised"},
    "remove": {"Authorised", "KeepsAnAdmin"},
    "leave": {"KeepsAnAdmin"},
    "invite": {"Authorised"},
    "redeem": {"OneTeamIfLocal"},
    "mintGrant": {"InTeam"},
    "sendOwn": {"CanAct"},
}


def _cert_value(value: Any, where: str) -> None:
    if value is not None:
        _record({"org": _symbol, "kind": _kind, "issuer": _issuer})(value, where)


# Each predicate over the model's record: its arguments, and the type of 'is'.
OBSERVATIONS: dict[
    str, tuple[Callable[[Any, str], None], Callable[[Any, str], None]]
] = {
    "cert": (_record({"subject": _symbol}), _cert_value),
    "revoked": (_record({"key": _symbol}), _bool),
    "valid": (_record({"org": _symbol, "key": _symbol, "kind": _kind}), _bool),
    "canAct": (_record({"key": _symbol}), _bool),
    "hasTeamCert": (_record({"org": _symbol, "team": _team, "key": _symbol}), _bool),
    "accepted": (_record({"org": _symbol, "team": _team, "key": _symbol}), _bool),
    "inTeam": (_record({"org": _symbol, "team": _team, "key": _symbol}), _bool),
    "grant": (_record({"session": _symbol}), _bool),
    "grantLive": (_record({"session": _symbol}), _bool),
}

TOP_FIELDS = {"format", "status", "description", "model", "cases"}
MODEL_FIELDS = {"path", "commit", "emitter"}
CASE_FIELDS = {
    "id",
    "source",
    "status",
    "rule",
    "setup",
    "who",
    "act",
    "args",
    "expect",
    "observe",
}
REFUSAL_FIELDS = CASE_FIELDS | {"neighbour"}
TOP_FIELDS_3 = TOP_FIELDS | {"localNamespace"}
CASE_FIELDS_3 = CASE_FIELDS | {"admission"}
RULES = {"any", "built", "admin", "team"}
# Only results that hold for every rule, or for the rule as built, can be run.
RUNNABLE_RULES = {"any", "built"}


@dataclass(frozen=True)
class Step:
    who: dict
    act: str
    args: dict


# An observation with no value before the act: format 1 states only after.
UNSTATED = object()


@dataclass(frozen=True)
class Observation:
    predicate: str
    args: dict
    expected: Any
    # The value before the act, from the same run of the model (format 3).
    was: Any = UNSTATED

    def label(self) -> str:
        return f"{self.predicate}({json.dumps(self.args, sort_keys=True)})"


@dataclass(frozen=True)
class Case:
    id: str
    source: str
    status: str
    rule: str
    setup: tuple[Step, ...]
    step: Step
    result: str
    premise: str | None
    neighbour: str | None
    observe: tuple[Observation, ...]
    format: str = FORMAT
    # The serving service's policy, and the model organisation it serves as
    # the literal namespace local (format 3).
    admission: str = "creatorChain"
    local_namespace: str | None = None
    propagation: str | None = None

    @property
    def runnable(self) -> bool:
        return self.status == "implemented"


def _party(value: Any, where: str) -> None:
    if type(value) is not dict or len(value) != 1 or set(value) - set(PARTY_FORMS):
        _refuse(where, f"party {value!r} is not one of {sorted(PARTY_FORMS)}")
    [(form, inner)] = value.items()
    PARTY_FORMS[form](inner, f"{where} party {form}")


def _step(value: Any, where: str, *, failed_premise: str | None = None) -> Step:
    """One act. In format 3 who asks and the issuer's shape are named premises
    of some acts, which a refused case may fail: ``failed_premise`` names it."""
    _fields(value, {"who", "act", "args"}, where)
    who, act, args = value["who"], value["act"], value["args"]
    _party(who, where)
    if act not in ACT_ARGS:
        _refuse(where, f"act {act!r} is not a model act")
    _record(ACT_ARGS[act])(args, f"{where} args of {act}")
    issuer_premise = failed_premise == f"{act}.Issuer"
    if (
        act == "registerByRoot"
        and args["cert"]["issuer"] != "root"
        and not issuer_premise
    ):
        _refuse(where, "registerByRoot registers a certificate issued by the root")
    if (
        act == "registerByParent"
        and args["cert"]["issuer"] == "root"
        and not issuer_premise
    ):
        _refuse(where, "registerByParent registers a certificate issued by a member")
    fixed = FIXED_PARTY.get(act)
    asker_named = failed_premise in (f"{act}.Asker", f"{act}.Issuer")
    if fixed is not None and not asker_named and who != fixed(args):
        _refuse(
            where, f"party {who!r} is not the party {act} is asked by, {fixed(args)!r}"
        )
    return Step(who=who, act=act, args=args)


def _observation(value: Any, where: str, *, with_was: bool = False) -> Observation:
    values = {"is", "was"} if with_was else {"is"}
    if (
        type(value) is not dict
        or not values <= set(value)
        or len(value) != len(values) + 1
    ):
        _refuse(where, f"an observation is one predicate and {sorted(values)}")
    [predicate] = [key for key in value if key not in values]
    if predicate not in OBSERVATIONS:
        _refuse(where, f"observation {predicate!r} is not known")
    check_args, check_value = OBSERVATIONS[predicate]
    check_args(value[predicate], f"{where} observation {predicate}")
    check_value(value["is"], f"{where} observation {predicate} is")
    if with_was:
        check_value(value["was"], f"{where} observation {predicate} was")
        return Observation(predicate, value[predicate], value["is"], value["was"])
    return Observation(predicate, value[predicate], value["is"])


def _case(value: Any, document_format: str = FORMAT, local_namespace=None) -> Case:
    where = f"case {value.get('id')!r}" if type(value) is dict else "case"
    expect = value.get("expect") if type(value) is dict else None
    refused = type(expect) is dict and expect.get("result") == "refused"
    v3 = document_format == FORMAT_3
    fields = CASE_FIELDS_3 if v3 else CASE_FIELDS
    if refused:
        fields = fields | {"neighbour"}
    if v3 and type(value) is dict and "propagation" in value:
        fields = fields | {"propagation"}
    _fields(value, fields, where)
    if v3:
        if value["admission"] not in ADMISSIONS:
            _refuse(where, f"admission {value['admission']!r} is unknown")
        if value.get("propagation", "after") not in PROPAGATIONS:
            _refuse(where, f"propagation {value['propagation']!r} is unknown")
    _symbol(value["id"], f"{where} id")
    if value["source"] not in {"seed", "emitted"}:
        _refuse(where, f"source {value['source']!r} is unknown")
    if value["status"] not in {"implemented", "design"}:
        _refuse(where, f"status {value['status']!r} is unknown")
    if value["rule"] not in RULES:
        _refuse(where, f"rule {value['rule']!r} is unknown")
    if value["status"] == "implemented" and value["rule"] not in RUNNABLE_RULES:
        _refuse(
            where,
            f"an implemented case's rule must be any or built, not {value['rule']!r}",
        )
    failed_premise = (
        expect.get("premise") if v3 and refused and type(expect) is dict else None
    )
    step = _step(
        {k: value[k] for k in ("who", "act", "args")},
        where,
        failed_premise=failed_premise,
    )
    if type(value["setup"]) is not list:
        _refuse(where, "setup must be a list of acts")
    setup = tuple(
        _step(item, f"{where} setup[{index}]")
        for index, item in enumerate(value["setup"])
    )
    premise = None
    if refused:
        _fields(expect, {"result", "premise"}, f"{where} expect")
        constructor, _, name = str(expect["premise"]).partition(".")
        # An emitted premise is the name of one of the act's model checks
        # (rows 92 and 93 of the model); a seed may name only listed ones.
        nameable = bool(name) if v3 else name in PREMISES.get(step.act, set())
        if constructor != step.act or not nameable:
            _refuse(
                where,
                f"premise {expect['premise']!r} is not a nameable premise of {step.act}",
            )
        premise = expect["premise"]
        _symbol(value["neighbour"], f"{where} neighbour")
    elif expect != {"result": "allowed"}:
        _refuse(where, f"result {expect!r} is neither allowed nor refused")
    if type(value["observe"]) is not list or not value["observe"]:
        _refuse(where, "a case needs at least one observation")
    observe = tuple(
        _observation(item, f"{where} observe[{index}]", with_was=v3)
        for index, item in enumerate(value["observe"])
    )
    return Case(
        id=value["id"],
        source=value["source"],
        status=value["status"],
        rule=value["rule"],
        setup=setup,
        step=step,
        result="refused" if refused else "allowed",
        premise=premise,
        neighbour=value.get("neighbour"),
        observe=observe,
        format=document_format,
        admission=value["admission"] if v3 else "creatorChain",
        local_namespace=local_namespace,
        propagation=value.get("propagation"),
    )


def _model(value: Any, emitted: bool) -> None:
    _fields(value, MODEL_FIELDS, "model")
    _symbol(value["path"], "model path")
    commit = value["commit"]
    if (
        type(commit) is not str
        or len(commit) != 40
        or set(commit) - set("0123456789abcdef")
    ):
        _refuse("model commit", f"{commit!r} is not a full commit id")
    emitter = value["emitter"]
    if emitter is not None:
        _symbol(emitter, "model emitter")
    elif emitted:
        _refuse(
            "model emitter",
            "emitted cases need the emitter invocation that produced them",
        )


def load_corpus(corpus: Any) -> list[Case]:
    """Every case of an aweb.trust-web-cases/1 or /3 document, or CaseFormatError."""
    if type(corpus) is not dict or corpus.get("format") not in (FORMAT, FORMAT_3):
        raise CaseFormatError(f"format is not {FORMAT} or {FORMAT_3}")
    document_format = corpus["format"]
    _fields(
        corpus, TOP_FIELDS_3 if document_format == FORMAT_3 else TOP_FIELDS, "document"
    )
    local_namespace = corpus.get("localNamespace")
    if document_format == FORMAT_3:
        _symbol(local_namespace, "localNamespace")
    if corpus["status"] != "experimental":
        raise CaseFormatError("document status must be experimental")
    if type(corpus["description"]) is not str:
        raise CaseFormatError("document description must be a string")
    if type(corpus["cases"]) is not list:
        raise CaseFormatError("cases must be a list")
    cases = [
        _case(value, document_format, local_namespace) for value in corpus["cases"]
    ]
    _model(corpus["model"], emitted=any(case.source == "emitted" for case in cases))
    by_id: dict[str, Case] = {}
    for case in cases:
        if case.id in by_id:
            raise CaseFormatError(f"duplicate case id {case.id!r}")
        by_id[case.id] = case
    for case in cases:
        if case.result == "allowed":
            continue
        neighbour = by_id.get(case.neighbour)
        if neighbour is None:
            raise CaseFormatError(
                f"case {case.id!r}: neighbour {case.neighbour!r} is absent"
            )
        if neighbour.result != "allowed" or neighbour.step.act != case.step.act:
            raise CaseFormatError(
                f"case {case.id!r}: neighbour {neighbour.id!r} must be an allowed {case.step.act}"
            )
        if neighbour.status != case.status:
            raise CaseFormatError(
                f"case {case.id!r}: neighbour {neighbour.id!r} has status {neighbour.status}"
            )
    return cases


# ---------------------------------------------------------------------------
# Disagreements between the model and the code
# ---------------------------------------------------------------------------

# Cases the code decides differently, each with the task that files it. They
# are held out of the gate, which claims agreement only for the cases it runs,
# and run as ordinary failing comparisons by trust_web_disagreements.py
# (make test-trust-web-disagreements). A case returns to the gate when its task
# is decided and that run agrees.
#
# aweb-adyz.2: the server sees a team-certificate revocation only after its
# cached revocation list refreshes (60 s fresh, 60 s stale:
# docs/aweb-sot.md:448-466); the model assumes one current record (A4).
DISAGREEMENTS: dict[str, str] = {
    "model-remove-member-ends-its-grant": "aweb-adyz.2",
}

# The format 1 diagnostic with no single-premise form in the emitted cases:
# after a removal both the acceptance and the team standing fail, so a mint
# then fails two premises. Run from the seed corpus by the disagreement run.
V1_DISAGREEMENTS: dict[str, str] = {
    "mint-grant-after-removal-refused": "aweb-adyz.2",
}

# The emitted cases the runner does not send: each names the act or premise
# it has no reviewed route or wire refusal for, and the task that owns it.
UNMAPPED_TASK = "aweb-adzf.10"
UNMAPPED: dict[str, str] = {
    "model-register-person-issued-by-member-refused": "premise registerByRoot.Issuer: the runner registers no root registration "
    "whose certificate names a member issuer",
    "model-register-person-in-missing-org-refused": "premise registerByRoot.OrgExists: no reviewed wire refusal, and its "
    "identity status reads as unavailable",
    "model-register-person-twice-refused": "premise registerByRoot.Fresh: the registry supersedes a current "
    "certificate rather than refusing it",
    "model-register-agent-for-another-parent-refused": "premise registerByParent.Asker: no reviewed wire refusal",
    "model-register-agent-twice-refused": "premise registerByParent.Fresh: the registry supersedes a current "
    "certificate rather than refusing it",
    "model-register-agent-issued-by-root-refused": "premise registerByParent.Issuer: the runner registers no parent "
    "registration whose certificate names the root",
    "model-revoke-self-unregistered-refused": "act revokeSelf of an unregistered identity: the runner has no did:aw to name",
    "model-revoke-self-by-another-refused": "premise revokeSelf.Asker: no reviewed wire refusal",
    "model-revoke-child-unregistered-refused": "act revokeChild of an unregistered identity: the runner has no did:aw to name",
    "model-revoke-child-issued-by-root-refused": "premise revokeChild.Issuer: the runner sends revokeChild only from the issuer",
    "model-revoke-child-by-sibling-refused": "premise revokeChild.Asker: the runner sends revokeChild only from the issuer",
    "model-revoke-by-org-unregistered-refused": "act revokeByOrg of an unregistered identity: the runner has no did:aw to name",
    "model-revoke-by-other-org-refused": "premise revokeByOrg.Authorised: no reviewed wire refusal",
    "model-admit-to-admin-team-refused": "premise admit.NotAdminTeam: the registry's certificate write does not check it",
    "model-admit-local-member-to-second-team-refused": "premise admit.OneTeamIfLocal: the registry's certificate write does not check it",
    "model-revoke-grant-by-another-refused": "act revokeGrant by a party with no certificate of the grant's team: "
    "the runner has no request to sign",
    "model-revoke-grant-not-minted-refused": "act revokeGrant of a grant never minted: the runner has no grant id to name",
}

# The admission and grant witnesses of the serving service's acceptance (B8):
# every one is gated, never unmapped.
B8_WITNESS_PREFIXES = (
    "model-accept-",
    "model-mint-grant",
    "model-remove-member-ends-its-acceptance",
)


# ---------------------------------------------------------------------------
# The real stack
# ---------------------------------------------------------------------------


@dataclass
class Stack:
    registry: Any
    server: Any
    client: RegistryClient


@asynccontextmanager
async def running_standalone_server(
    database_url: str, redis: Redis, registry: Any
) -> AsyncIterator[Any]:
    """The server built by its standalone constructor (implicit-local
    admission), with this stack's database, Redis and AWID client supplied as
    an embedding host supplies them (as test_dashboard_privacy's stack does)."""
    from awid.db_config import build_database_config
    from awid_service.testing import ServiceTransport
    from pgdbm import AsyncDatabaseManager

    from aweb.api import _build_awid_registry_client, create_app
    from aweb.db import DatabaseInfra
    from aweb.member_admission import MemberAdmission
    from aweb.testing import SERVER_URL, Server

    pool = await AsyncDatabaseManager.create_shared_pool(
        build_database_config(
            connection_string=database_url,
            min_connections=1,
            max_connections=5,
            server_settings={"application_name": "trust_web_standalone_server"},
        )
    )
    infra = DatabaseInfra()
    try:
        await infra.initialize(shared_pool=pool)
        app = create_app(public_origin=SERVER_URL)
        assert app.state.member_admission is MemberAdmission.IMPLICIT_LOCAL
        app.state.db = infra
        app.state.redis = redis
        client = _build_awid_registry_client(
            app, redis, registry.transport, registry.namespace_authority
        )
        app.state.awid_registry_client = client
        try:
            yield Server(
                app=app, db=infra, transport=ServiceTransport(app), url=SERVER_URL
            )
        finally:
            await client.aclose()
    finally:
        await infra.close()
        await pool.close()


@pytest_asyncio.fixture
async def stack_factory(test_db_factory, monkeypatch):
    """Each call: a real AWID and a real aweb server on fresh databases.

    The server verifies every team certificate against that AWID and requires
    it to be registered there (AWEB_REQUIRE_REGISTERED_CERTIFICATES). It is the
    library-mode server, which requires the member's creator chain, unless the
    case's policy is implicit-local: then the standalone server. Its namespace
    authority answers from this AWID's own namespaces.
    """
    monkeypatch.setenv("AWEB_DATABASE_URL", "postgresql://unused/test")
    monkeypatch.setenv("AWID_SERVICE_TOKEN", SERVICE_TOKEN)
    monkeypatch.setenv("AWID_REGISTRY_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", "true")

    @asynccontextmanager
    async def start(admission: str = "creatorChain") -> AsyncIterator[Stack]:
        suffix = uuid4().hex[:8]
        awid_db = await test_db_factory.create_db(suffix=f"trust_web_awid_{suffix}")
        server_db = await test_db_factory.create_db(suffix=f"trust_web_aweb_{suffix}")
        async with Redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            decode_responses=True,
        ) as redis:
            async with running_registry(
                awid_db.config.get_dsn(), redis=redis
            ) as registry:
                serving = (
                    running_standalone_server(
                        server_db.config.get_dsn(), redis, registry
                    )
                    if admission == "implicitLocal"
                    else running_server(
                        server_db.config.get_dsn(),
                        redis,
                        awid_transport=registry.transport,
                        domain_verifier=registry.namespace_authority,
                    )
                )
                async with serving as server:
                    client = RegistryClient(
                        registry_url=REGISTRY_URL, transport=registry.transport
                    )
                    try:
                        yield Stack(registry=registry, server=server, client=client)
                    finally:
                        await client.aclose()

    return start


# ---------------------------------------------------------------------------
# Running a case
# ---------------------------------------------------------------------------


class NotRunnable(Exception):
    """The case is not one the runner may send."""


class SetupRefused(AssertionError):
    """A setup act, which the case says is allowed, was refused."""


class Unavailable(AssertionError):
    """An observation could not be read; it is not a false predicate."""


@dataclass(frozen=True)
class Refusal:
    status: int
    code: str | None
    detail: str

    def describe(self) -> str:
        return f"{self.status} {self.code or repr(self.detail)}"


@dataclass(frozen=True)
class Run:
    refusal: Refusal | None
    before: dict[str, Any]
    after: dict[str, Any]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _signer(key: SigningKey) -> Callable[[bytes], tuple[str, bytes]]:
    return lambda payload: (
        did_key_from_signing_key(bytes(key)),
        key.sign(payload).signature,
    )


def _team_name(team: str | dict) -> str:
    """The registry name of a model team: ``"admin"`` or ``{"named": n}``."""
    if team == "admin":
        return "admin"
    return f"t{team['named']}"


@dataclass
class _Identity:
    org: str
    did_aw: str
    chain: list[dict]
    # The member that issued it, or None when the root did.
    issuer: str | None


@dataclass
class _Membership:
    team_id: str
    certificate_id: str
    certificate: dict


@dataclass
class _Grant:
    grant_id: str
    team_id: str
    # The model's grant this real grant was minted for.
    binding: dict


@dataclass
class World:
    """The model's symbols bound to real keys, domains and records of one stack."""

    stack: Stack
    keys: dict[str, SigningKey] = field(default_factory=dict)
    domains: dict[str, str] = field(default_factory=dict)
    roots: dict[str, SigningKey] = field(default_factory=dict)
    team_keys: dict[str, SigningKey] = field(default_factory=dict)
    identities: dict[str, _Identity] = field(default_factory=dict)
    did_aws: dict[str, tuple[str, str]] = field(default_factory=dict)
    memberships: dict[tuple[str, str], _Membership] = field(default_factory=dict)
    sessions: dict[str, dict] = field(default_factory=dict)
    session_keys: dict[str, SigningKey] = field(default_factory=dict)
    grants: dict[str, _Grant] = field(default_factory=dict)
    format: str = FORMAT
    # The model organisation served as the literal namespace local (format 3).
    local_namespace: str | None = None

    # -- symbols ----------------------------------------------------------

    def key(self, symbol: str) -> SigningKey:
        return self.keys.setdefault(symbol, SigningKey.generate())

    def did_key(self, symbol: str) -> str:
        return did_key_from_signing_key(bytes(self.key(symbol)))

    def session_key(self, session: str) -> SigningKey:
        return self.session_keys.setdefault(session, SigningKey.generate())

    def domain(self, org: str) -> str:
        if org == self.local_namespace:
            return "local"
        return self.domains.setdefault(org, f"{org}-{uuid4().hex[:10]}.trust-web.test")

    def symbol_of_did_aw(self, did_aw: str) -> str:
        [symbol] = [s for s, (d, _) in self.did_aws.items() if d == did_aw]
        return symbol

    def party_key(self, who: dict) -> SigningKey:
        """The key whoever ``who`` names signs with."""
        if "id" in who:
            return self.key(who["id"])
        if "controller" in who:
            controlled = who["controller"]
            if "root" in controlled:
                return self.roots[controlled["root"]]
            team = controlled["team"]
            return self.team_keys[self.team_id(team["org"], team["team"])]
        raise NotRunnable(f"party {who!r} has no key in the runner")

    # -- wire prerequisites the model has no act for ----------------------

    async def did_aw(self, symbol: str, org: str) -> str:
        """Register ``symbol``'s did:aw through AWID's own route, once, for
        an identity in ``org``."""
        if symbol not in self.did_aws:
            did_aw = await self.stack.registry.register_did(self.key(symbol))
            self.did_aws[symbol] = (did_aw, org)
        return self.did_aws[symbol][0]

    def team_id(self, org: str, team: dict) -> str:
        return f"{_team_name(team)}:{self.domain(org)}"

    async def ensure_team(self, org: str, team: dict) -> str:
        """Create the team by its namespace controller, once (docs/identity.md:95-100)."""
        team_id = self.team_id(org, team)
        if team_id not in self.team_keys:
            self.team_keys[team_id] = SigningKey.generate()
            await self.stack.registry.add_team(
                team_id,
                did_key_from_signing_key(bytes(self.team_keys[team_id])),
                namespace_controller=self.roots[org],
            )
        return team_id

    async def ensure_teams(self, step: Step) -> None:
        """Every team a step names exists before the step is sent."""
        controlled = step.who.get("controller", {})
        if "team" in controlled:
            await self.ensure_team(
                controlled["team"]["org"], controlled["team"]["team"]
            )
        membership = step.args.get("membership") or step.args.get("grant")
        if membership is not None:
            await self.ensure_team(membership["org"], membership["team"])
        grant = step.args.get("grant")
        if grant is not None:
            # A session names one model grant, so it can be observed before
            # the grant exists.
            bound = self.sessions.setdefault(grant["session"], grant)
            if bound != grant:
                raise NotRunnable(
                    f"session {grant['session']} names two grants: {bound!r} and {grant!r}"
                )

    def membership(self, org: str, team: dict, member: str) -> _Membership:
        team_id = self.team_id(org, team)
        found = self.memberships.get((team_id, member))
        if found is None:
            found = _Membership(
                team_id=team_id,
                certificate_id=f"tw-{uuid4().hex}",
                certificate={},
            )
            self.memberships[(team_id, member)] = found
        return found

    def team_headers(
        self, member: str, team_id: str, body: bytes, *, signer: str | None = None
    ) -> dict:
        """``member``'s certificate of ``team_id``, presented in a request
        signed by ``signer`` (the member itself unless named)."""
        certificate = self.memberships[(team_id, member)].certificate
        signer = signer or member
        return {
            **_signed_team_headers(
                bytes(self.key(signer)),
                self.did_key(signer),
                team_id,
                _encode_certificate(certificate),
                body,
            ),
            "Content-Type": "application/json",
        }

    async def connect(self, member: str, team_id: str, org: str) -> None:
        """The admitted member's team server learns it, through POST /v1/connect
        (format 1, which has no acceptance act). The connection carries a
        root-issued agent leaf for the member's key: the creator chain the
        server requires, supplied by the runner as a wire prerequisite."""
        body = json.dumps({"hostname": "trust-web"}).encode()
        headers = self.team_headers(member, team_id, body)
        leaf = {"org": org, "subject": member, "kind": "agent", "issuer": "root"}
        headers["X-AWID-ID-Chain"] = _b64url(
            canonical_json_bytes(self.carried_chain(leaf))
        )
        async with self.stack.server.client() as client:
            response = await client.post("/v1/connect", content=body, headers=headers)
        if response.status_code != 200:
            raise SetupRefused(
                f"connect {member} to {team_id}: {response.status_code} {response.text}"
            )

    # -- acts ---------------------------------------------------------------

    async def perform(self, step: Step) -> Refusal | None:
        """Send one model act; None when accepted, its refusal otherwise."""
        act = getattr(self, f"_act_{step.act}", None)
        if act is None:
            raise NotRunnable(f"act {step.act} has no route in the runner")
        try:
            await act(step)
        except RegistryError as refused:
            return Refusal(refused.status_code, refused.code, str(refused.detail))
        except _ServerRefusal as refused:
            return refused.refusal
        return None

    async def _act_createOrg(self, step: Step) -> None:
        org = step.args["org"]
        self.roots[org] = SigningKey.generate()
        await self.stack.registry.ensure_namespace(
            domain=self.domain(org), controller=bytes(self.roots[org])
        )

    async def _register(self, step: Step, parent_chain: list[dict]) -> None:
        cert = step.args["cert"]
        subject = cert["subject"]
        did_aw = await self.did_aw(subject, cert["org"])
        domain = self.domain(cert["org"])
        issuer = cert["issuer"]
        parent = (
            {"kind": "namespace", "id": domain}
            if issuer == "root"
            else {"kind": "identity", "id": self.identities[issuer["member"]].did_aw}
        )
        signer = self.party_key(step.who)
        fields = {
            "v": 1,
            "type": "aweb.id-certificate",
            "id": did_aw,
            "domain": domain,
            "parent": parent,
            "kind": {"person": "human", "agent": "agent"}[cert["kind"]],
            "issuer_key": did_key_from_signing_key(bytes(signer)),
            "issued_at": _now(),
        }
        signed = {
            "certificate": fields,
            "signature": _b64url(
                signer.sign(id_certificate_signing_bytes(fields)).signature
            ),
        }
        chain = [*parent_chain, signed]
        # The model's actor signs the certificate; the subject's own key signs
        # the covering request, which is how AWID checks the subject holds it.
        await self.stack.client.register_id_certificate(
            {"v": 1, "type": "aweb.id-chain", "certificates": chain},
            signer=_signer(self.key(subject)),
            expected_head=None,
            invitation_id=None,
        )
        self.identities[subject] = _Identity(
            org=cert["org"],
            did_aw=did_aw,
            chain=chain,
            issuer=None if issuer == "root" else issuer["member"],
        )

    async def _act_registerByRoot(self, step: Step) -> None:
        await self._register(step, [])

    async def _act_registerByParent(self, step: Step) -> None:
        parent = step.args["cert"]["issuer"]["member"]
        await self._register(step, self.identities[parent].chain)

    async def _revoke(self, step: Step) -> None:
        symbol = step.args["subject"]
        subject = self.identities[symbol]
        # AWID revokes only the head the request names: the subject's current
        # certificate, read from the registry's own status.
        status = await self._status(symbol)
        entry = self._entry(status, subject.did_aw)
        if entry is None:
            raise Unavailable(f"no current certificate to revoke for {symbol}")
        await self.stack.client.revoke_id_certificate(
            self.domain(subject.org),
            subject.did_aw,
            signer=_signer(self.party_key(step.who)),
            expected_head=entry["current_certificate_id"],
        )

    _act_revokeSelf = _revoke
    _act_revokeByOrg = _revoke

    async def _act_revokeChild(self, step: Step) -> None:
        issuer = self.identities[step.args["subject"]].issuer
        if step.who != {"id": issuer}:
            # revokeChild is asked by the subject's issuer; another party's
            # revocation is a refusal whose premise the model has not named.
            raise NotRunnable(
                f"revokeChild of {step.args['subject']} is asked by {issuer!r}, not {step.who!r}"
            )
        await self._revoke(step)

    async def _act_admit(self, step: Step) -> None:
        m = step.args["membership"]
        membership = self.membership(m["org"], m["team"], m["member"])
        signer = self.party_key(step.who)
        # The certificate is always the team's own, signed by its key; only the
        # party asking for its registration is the case's. A member the case
        # registered is its identity: the certificate names that did:aw (format
        # 3). Any other member is local, a did:key with no did:aw.
        enrolled = self.identities.get(m["member"]) if self.format == FORMAT_3 else None
        did_aw = enrolled.did_aw if enrolled is not None else None
        scope = "global" if enrolled is not None else "local"
        team_key = self.team_keys[membership.team_id]
        certificate = _make_certificate(
            bytes(team_key),
            did_key_from_signing_key(bytes(team_key)),
            self.did_key(m["member"]),
            certificate_id=membership.certificate_id,
            team_id=membership.team_id,
            alias=m["member"],
            identity_scope=scope,
            member_did_aw=did_aw or "",
        )
        name, domain = membership.team_id.split(":", 1)
        await self.stack.client.register_team_certificate(
            domain,
            name,
            team_controller_signing_key=bytes(signer),
            certificate_id=membership.certificate_id,
            member_did_key=self.did_key(m["member"]),
            member_did_aw=did_aw,
            member_address=None,
            alias=m["member"],
            identity_scope=scope,
            certificate=base64.b64encode(canonical_json_bytes(certificate)).decode(
                "ascii"
            ),
        )
        membership.certificate = certificate
        if self.format == FORMAT:
            # Format 1 has no acceptance act: admitting also connects.
            await self.connect(m["member"], membership.team_id, m["org"])

    def carried_chain(self, cert: dict) -> dict:
        """The chain a request carries for ``cert``: a leaf for the subject's
        exact local key, signed by its issuer, above the issuer's own chain."""
        domain = self.domain(cert["org"])
        issuer = cert["issuer"]
        if issuer == "root":
            parent = {"kind": "namespace", "id": domain}
            signer = self.roots[cert["org"]]
            above: list[dict] = []
        else:
            parent_identity = self.identities[issuer["member"]]
            parent = {"kind": "identity", "id": parent_identity.did_aw}
            signer = self.key(issuer["member"])
            above = parent_identity.chain
        fields = {
            "v": 1,
            "type": "aweb.id-certificate",
            "id": self.did_key(cert["subject"]),
            "domain": domain,
            "parent": parent,
            "kind": {"person": "human", "agent": "agent"}[cert["kind"]],
            "issuer_key": did_key_from_signing_key(bytes(signer)),
            "issued_at": _now(),
        }
        leaf = {
            "certificate": fields,
            "signature": _b64url(
                signer.sign(id_certificate_signing_bytes(fields)).signature
            ),
        }
        return {"v": 1, "type": "aweb.id-chain", "certificates": [*above, leaf]}

    async def _act_accept(self, step: Step) -> None:
        """The member's request to its team's server, POST /v1/connect, with the
        evidence the case names: none, the registered identity its certificate
        names, or a carried leaf in X-AWID-ID-Chain."""
        m = step.args["membership"]
        membership = self.membership(m["org"], m["team"], m["member"])
        if not membership.certificate:
            # The model's member holds no certificate: the request presents
            # one the team signs that the registry does not hold.
            team_key = self.team_keys[membership.team_id]
            membership.certificate = _make_certificate(
                bytes(team_key),
                did_key_from_signing_key(bytes(team_key)),
                self.did_key(m["member"]),
                certificate_id=membership.certificate_id,
                team_id=membership.team_id,
                alias=m["member"],
                identity_scope="local",
            )
        body = json.dumps({"hostname": "trust-web"}).encode()
        headers = self.team_headers(
            m["member"], membership.team_id, body, signer=step.who["id"]
        )
        evidence = step.args["evidence"]
        if isinstance(evidence, dict):
            # Encoded as the wire carries it, without the client's own shape
            # check, so the server's verifier judges a shape the model refuses.
            raw = canonical_json_bytes(self.carried_chain(evidence["carried"]))
            headers["X-AWID-ID-Chain"] = _b64url(raw)
        await self._server("POST", "/v1/connect", headers, body)

    async def settle_identity_evidence(self) -> None:
        """Reach the propagation boundary for identity revocations: the server's
        cached identity-tree status for every namespace of the case is
        invalidated, so its next read is current. Team-certificate caches are
        left alone (aweb-adyz.2)."""
        client = self.stack.server.app.state.awid_registry_client
        for org in {
            *self.domains,
            *([self.local_namespace] if self.local_namespace else []),
        }:
            await client._invalidate_id_status_cache(self.domain(org))

    async def _act_remove(self, step: Step) -> None:
        m = step.args["membership"]
        membership = self.membership(m["org"], m["team"], m["member"])
        name, domain = membership.team_id.split(":", 1)
        await self.stack.client.revoke_team_certificate(
            domain,
            name,
            team_controller_signing_key=bytes(self.party_key(step.who)),
            certificate_id=membership.certificate_id,
        )

    async def _server(self, method: str, path: str, headers: dict, body: bytes) -> dict:
        async with self.stack.server.client() as client:
            response = await client.request(method, path, content=body, headers=headers)
        if response.status_code >= 300:
            raise _ServerRefusal(_server_refusal(response))
        return response.json()

    async def _act_mintGrant(self, step: Step) -> None:
        g = step.args["grant"]
        if g["maySend"] is not True:
            raise NotRunnable("the runner mints only a sending grant")
        team_id = self.team_id(g["org"], g["team"])
        body = json.dumps(
            {
                "grant_did_key": did_key_from_signing_key(
                    bytes(self.session_key(g["session"]))
                ),
                "scopes": GRANT_SCOPES,
                "ttl_seconds": GRANT_TTL_SECONDS,
            }
        ).encode()
        minted = await self._server(
            "POST",
            "/v1/identity-grants",
            self.team_headers(g["subject"], team_id, body, signer=step.who["id"]),
            body,
        )
        self.grants[g["session"]] = _Grant(
            grant_id=minted["grant_id"], team_id=team_id, binding=g
        )

    async def _act_revokeGrant(self, step: Step) -> None:
        g = step.args["grant"]
        grant = self.grants.get(g["session"])
        if grant is None:
            raise NotRunnable(f"session {g['session']} was never answered with a grant")
        if grant.binding != g:
            raise NotRunnable(
                f"revokeGrant names {g!r}, but session {g['session']} holds {grant.binding!r}"
            )
        # The party is the grant's subject (the format checks it), which signs
        # with its own team certificate.
        await self._server(
            "POST",
            f"/v1/identity-grants/{grant.grant_id}/revoke",
            self.team_headers(step.who["id"], grant.team_id, b""),
            b"",
        )

    # -- observations ---------------------------------------------------

    async def observe(self, observation: Observation) -> Any:
        reader = getattr(self, f"_read_{observation.predicate}", None)
        if reader is None:
            raise NotRunnable(
                f"observation {observation.predicate} has no reading in the runner"
            )
        return await reader(observation.args)

    async def _status(self, symbol: str) -> dict:
        """The registry's own current answer for ``symbol``'s identity, uncached."""
        if symbol not in self.did_aws:
            # Identity status is asked by did:aw; a key with none cannot be asked.
            raise NotRunnable(
                f"{symbol} has no did:aw, so the registry cannot be asked about it"
            )
        did_aw, org = self.did_aws[symbol]
        domain = self.domain(org)
        try:
            return await self.stack.client.fetch_id_certificate_status(
                domain,
                {"v": 1, "domain": domain, "ids": [did_aw]},
                registry_origin=REGISTRY_URL,
            )
        except RegistryError as error:
            raise Unavailable(
                f"identity status of {symbol}: {error.status_code} {error.detail}"
            ) from error

    @staticmethod
    def _entry(status: dict, did_aw: str) -> dict | None:
        found = [entry for entry in status["identities"] if entry["id"] == did_aw]
        return found[0] if found else None

    async def _read_cert(self, args: dict) -> dict | None:
        symbol = args["subject"]
        status = await self._status(symbol)
        did_aw, org = self.did_aws[symbol]
        entry = self._entry(status, did_aw)
        if entry is None:
            return None
        [current] = [c for c in entry["certificates"] if c["superseded_at"] is None]
        cert = current["signed"]["certificate"]
        parent = cert["parent"]
        return {
            "org": org,
            "kind": {"human": "person", "agent": "agent"}[cert["kind"]],
            "issuer": "root"
            if parent["kind"] == "namespace"
            else {"member": self.symbol_of_did_aw(parent["id"])},
        }

    async def _read_revoked(self, args: dict) -> bool:
        symbol = args["key"]
        status = await self._status(symbol)
        entry = self._entry(status, self.did_aws[symbol][0])
        return entry is not None and entry["revocation"] is not None

    async def _read_valid(self, args: dict) -> bool:
        symbol = args["key"]
        status = await self._status(symbol)
        did_aw, org = self.did_aws[symbol]
        if self._entry(status, did_aw) is None:
            # The registry holds no identity certificate for it.
            return False
        identity = self.identities[symbol]
        if org != args["org"]:
            return False
        verdict = verify_id_chain(
            {"v": 1, "type": "aweb.id-chain", "certificates": identity.chain},
            subject={"id": identity.did_aw, "did_key": self.did_key(symbol)},
            evidence=IDChainEvidence(
                status=status,
                namespace_authority={
                    "domain": self.domain(identity.org),
                    "dns_name": f"_awid.{self.domain(identity.org)}",
                    "inherited": False,
                    "controller_key": did_key_from_signing_key(
                        bytes(self.roots[identity.org])
                    ),
                },
                age_seconds=0,
            ),
            domain=self.domain(identity.org),
        )
        if verdict["identity_valid"] is None:
            raise Unavailable(f"chain verdict of {symbol}: {verdict['reason']}")
        kind = {"human": "person", "agent": "agent"}.get(verdict["kind"])
        return verdict["identity_valid"] is True and kind == args["kind"]

    async def _read_hasTeamCert(self, args: dict) -> bool:
        membership = self.membership(args["org"], args["team"], args["key"])
        name, domain = membership.team_id.split(":", 1)
        status = await self.stack.client.get_team_certificate_status_fresh(
            domain, name, membership.certificate_id, registry_url=REGISTRY_URL
        )
        return status is not None and status["status"] == "active"

    async def _read_accepted(self, args: dict) -> bool:
        """Whether the server accepts the member's credential now: its own row
        holds this exact certificate as accepted, and the certificate stands at
        the registry, read uncached."""
        membership = self.membership(args["org"], args["team"], args["key"])
        accepted = await self.stack.server.db.get_manager("aweb").fetch_value(
            "SELECT certificate_id FROM {{tables.agents}} "
            "WHERE team_id = $1 AND did_key = $2 AND deleted_at IS NULL",
            membership.team_id,
            self.did_key(args["key"]),
        )
        if accepted != membership.certificate_id:
            return False
        return await self._read_hasTeamCert(args)

    async def _grant_rows(self, session: str) -> list:
        """The server's own grants for ``session``'s key, unrevoked, whoever
        may list them."""
        key = did_key_from_signing_key(bytes(self.session_key(session)))
        return await self.stack.server.db.get_manager("aweb").fetch_all(
            "SELECT grant_id FROM {{tables.identity_session_grants}} "
            "WHERE grant_did_key = $1 AND revoked_at IS NULL",
            key,
        )

    async def _subject_read(self, session: str, path: str) -> dict:
        """A read of ``session``'s grant by its subject, signed with the
        subject's own team certificate."""
        bound = self.sessions.get(session)
        if bound is None:
            raise NotRunnable(f"session {session} names no grant in the case")
        team_id = self.team_id(bound["org"], bound["team"])
        if (team_id, bound["subject"]) not in self.memberships:
            raise NotRunnable(f"{bound['subject']} holds no certificate of {team_id}")
        async with self.stack.server.client() as client:
            response = await client.get(
                path, headers=self.team_headers(bound["subject"], team_id, b"")
            )
        if response.status_code != 200:
            raise Unavailable(
                f"grant {session} as read by {bound['subject']}: "
                f"{response.status_code} {response.text}"
            )
        return response.json()

    async def _read_grant(self, args: dict) -> bool:
        """Whether the grant stands in the server's record, as its subject reads it.

        A minted grant is read by its exact status: standing is unrevoked and
        effectively active, gone is revoked with a revocation time. Before any
        grant was minted for the session, its subject's own list must hold no
        unrevoked grant for the session's key.
        """
        session = args["session"]
        grant = self.grants.get(session)
        if grant is None and self.format == FORMAT_3:
            # The subject may hold no accepted row from which to list grants.
            if await self._grant_rows(session):
                raise Unavailable(
                    f"session {session} has a grant the runner was not given"
                )
            return False
        if grant is None:
            listed = await self._subject_read(session, "/v1/identity-grants")
            key = did_key_from_signing_key(bytes(self.session_key(session)))
            unrevoked = [
                g
                for g in listed["grants"]
                if g["grant_did_key"] == key and g["revoked_at"] is None
            ]
            if unrevoked:
                raise Unavailable(
                    f"session {session} has a grant the runner was not given"
                )
            return False
        status = await self._subject_read(
            session, f"/v1/identity-grants/{grant.grant_id}/status"
        )
        if status["revoked_at"] is None and status["effective_status"] == "active":
            return True
        if status["revoked_at"] is not None and status["effective_status"] == "revoked":
            return False
        raise Unavailable(
            f"grant {session}: revoked_at {status['revoked_at']!r}, "
            f"effective_status {status['effective_status']!r}"
        )

    async def _read_grantLive(self, args: dict) -> bool:
        """Whether the server lets the grant's session key act now: a read the
        grant's scopes allow, signed with that key, changing nothing.

        This goes through the server's ordinary request path, so it sees team
        revocations only as the server's cached revocation list does. Only the
        refusals that state the grant's own end count as not live; any other
        refusal, and a session never answered with a grant, cannot be read.
        """
        grant = self.grants.get(args["session"])
        if grant is None:
            raise Unavailable(
                f"session {args['session']} has no grant to use: the runner cannot try it"
            )
        path = "/v1/messages/inbox"
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = canonical_json_bytes(
            {
                "v": 1,
                "auth": "identity-grant",
                "method": "GET",
                "path": path,
                "grant_id": grant.grant_id,
                "body_sha256": hashlib.sha256(b"").hexdigest(),
                "timestamp": timestamp,
                "aud": self.stack.server.url,
            }
        )
        session = self.session_key(args["session"])
        did_key = did_key_from_signing_key(bytes(session))
        headers = {
            "Authorization": f"AWEB-Grant DIDKey {did_key} {sign_message(bytes(session), payload)}",
            "X-AWEB-Grant-ID": grant.grant_id,
            "X-AWEB-Timestamp": timestamp,
            "X-AWEB-Signed-Payload": _b64url(payload),
        }
        async with self.stack.server.client() as client:
            response = await client.get(path, headers=headers)
        if response.status_code == 200:
            return True
        detail = response.json().get("detail") if response.status_code == 403 else None
        if isinstance(detail, str) and detail.startswith(GRANT_ENDED):
            return False
        raise Unavailable(
            f"grant {args['session']}: {response.status_code} {response.text}"
        )


# The grant-use refusals that state the grant has ended: revoked itself, or
# its issuing certificate revoked or superseded
# (server/src/aweb/identity_grant_auth.py:236-259).
GRANT_ENDED = ("grant revoked", "grant issuing certificate revoked.")
GRANT_SCOPES = ["mail.read", "mail.send"]
GRANT_TTL_SECONDS = 3600


class _ServerRefusal(Exception):
    def __init__(self, refusal: Refusal) -> None:
        super().__init__(refusal.describe())
        self.refusal = refusal


def _server_refusal(response) -> Refusal:
    detail = response.json().get("detail")
    if isinstance(detail, dict):
        return Refusal(
            response.status_code, detail.get("code"), str(detail.get("message"))
        )
    return Refusal(response.status_code, None, str(detail))


async def run_case(stack: Stack, case: Case) -> Run:
    """Replay ``case``'s setup, read its observations, send its act, read them again."""
    if not case.runnable:
        raise NotRunnable(f"case {case.id} is a design case and is never sent")
    world = World(stack, format=case.format, local_namespace=case.local_namespace)
    for index, step in enumerate(case.setup):
        await world.ensure_teams(step)
        refusal = await world.perform(step)
        if refusal is not None:
            raise SetupRefused(
                f"setup[{index}] {step.act} by {step.who} refused: {refusal.describe()} {refusal.detail}"
            )
    if case.propagation == "after":
        await world.settle_identity_evidence()
    await world.ensure_teams(case.step)
    if case.step.act in ("registerByRoot", "registerByParent"):
        # The subject's did:aw is a wire prerequisite of the registration,
        # registered before the record is first observed.
        cert = case.step.args["cert"]
        await world.did_aw(cert["subject"], cert["org"])
    before = {o.label(): await world.observe(o) for o in case.observe}
    refusal = await world.perform(case.step)
    if case.propagation == "after":
        await world.settle_identity_evidence()
    after = {o.label(): await world.observe(o) for o in case.observe}
    return Run(refusal=refusal, before=before, after=after)


# ---------------------------------------------------------------------------
# Comparing a run with its case
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WireRefusal:
    """A refusal a premise's failure is expected to produce at its route:
    the status with the structured code, or with the released detail where
    the route sends no code."""

    status: int
    code: str | None = None
    detail: str | None = None
    source: str = ""
    # A detail that names the request's own key or team: its fixed opening.
    detail_prefix: str | None = None

    def matches(self, refusal: Refusal) -> bool:
        if refusal.status != self.status:
            return False
        if self.code is not None:
            return refusal.code == self.code
        if self.detail_prefix is not None:
            return refusal.code is None and refusal.detail.startswith(
                self.detail_prefix
            )
        return refusal.code is None and refusal.detail == self.detail

    def describe(self) -> str:
        if self.detail_prefix is not None:
            return f"{self.status} {self.detail_prefix!r}..."
        return f"{self.status} {self.code or repr(self.detail)}"


@dataclass(frozen=True)
class PremiseRefusals:
    """Every reviewed wire form of one premise's failure. A premise has more
    than one only where the route tells apart cases the model's premise joins."""

    forms: tuple[WireRefusal, ...]

    def matches(self, refusal: Refusal) -> bool:
        return any(form.matches(refusal) for form in self.forms)

    def describe(self) -> str:
        return " or ".join(form.describe() for form in self.forms)


SIGNER_IS_NOT_THE_MEMBER = PremiseRefusals(
    (
        WireRefusal(
            401,
            detail="member_key_mismatch",
            source="awid/src/awid/team_certificate.py:292-293, "
            "server/src/aweb/team_auth_deps.py:935",
        ),
    )
)

TEAM_CONTROLLER_ONLY = PremiseRefusals(
    (
        WireRefusal(
            403,
            detail="Only the team controller can perform this action",
            source="awid/src/awid_service/routes/teams.py:143-148",
        ),
    )
)

# Reviewed: each entry cites where its route refuses for that premise.
REFUSALS: dict[str, PremiseRefusals] = {
    "registerByRoot.Authorised": PremiseRefusals(
        (
            WireRefusal(
                422,
                code="issuer_key_not_current",
                source="awid/src/awid_service/id_registration.py:197-201",
            ),
        )
    ),
    "registerByParent.MayIssue": PremiseRefusals(
        (
            WireRefusal(
                422,
                code="human_issuer_is_agent",
                source="awid/src/awid_service/id_registration.py:220-221",
            ),
        )
    ),
    # The model's Valid parent: the registry refuses a revoked parent itself,
    # then the parent's whole current chain with the verifier's reason.
    "registerByParent.Valid": PremiseRefusals(
        (
            WireRefusal(
                422,
                code="parent_revoked",
                source="awid/src/awid_service/id_registration.py:222-223",
            ),
            WireRefusal(
                422,
                code="revoked",
                source="awid/src/awid_service/id_registration.py:116-130, "
                "awid/src/awid/id_certificates.py:857-859",
            ),
        )
    ),
    "revokeChild.Valid": PremiseRefusals(
        (
            WireRefusal(
                403,
                code="revocation_forbidden",
                source="awid/src/awid_service/id_revocation.py:86-98",
            ),
        )
    ),
    "admit.Authorised": TEAM_CONTROLLER_ONLY,
    "remove.Authorised": TEAM_CONTROLLER_ONLY,
    "mintGrant.InTeam": PremiseRefusals(
        (
            WireRefusal(
                401,
                code="certificate_revoked",
                source="server/src/aweb/team_auth.py:40-47",
            ),
        )
    ),
    # The member's request presents a team-signed certificate the registry
    # does not hold (AWEB_REQUIRE_REGISTERED_CERTIFICATES).
    "accept.Stands": PremiseRefusals(
        (
            WireRefusal(
                401,
                detail="unregistered",
                source="server/src/aweb/team_auth_deps.py:929-935, "
                "server/src/aweb/team_auth.py:55-57",
            ),
        )
    ),
    # Another key signs a request presenting the member's certificate.
    "accept.Asker": SIGNER_IS_NOT_THE_MEMBER,
    "mintGrant.Asker": SIGNER_IS_NOT_THE_MEMBER,
    # The subject signs with a standing certificate the server has accepted no
    # row under.
    "mintGrant.Accepted": PremiseRefusals(
        (
            WireRefusal(
                403,
                detail_prefix="Agent not connected: no agent with did_key ",
                source="server/src/aweb/team_auth_deps.py:526-530",
            ),
        )
    ),
    "mintGrant.FreshSession": PremiseRefusals(
        (
            WireRefusal(
                409,
                detail="an active grant already exists for this grant_did_key",
                source="server/src/aweb/routes/identity_grants.py:149-152",
            ),
        )
    ),
}

# The member's request carries no chain where its policy requires one.
MEMBER_CHAIN_REQUIRED = PremiseRefusals(
    (
        WireRefusal(
            403,
            detail="member_chain_required",
            source="server/src/aweb/member_admission.py:68-74, "
            "server/src/aweb/routes/connect.py (MemberChainRefusal)",
        ),
    )
)


def _chain_refused(reason: str) -> PremiseRefusals:
    """The verifier's typed reason for the chain a request carries, refused
    before admission (docs/id-certificates.md:118-123)."""
    return PremiseRefusals(
        (
            WireRefusal(
                403,
                detail=reason,
                source="server/src/aweb/id_chain_auth.py:143-147, "
                "awid/src/awid/id_certificates.py (verify_id_chain)",
            ),
        )
    )


# Where one premise joins inputs the route tells apart, each case's own
# reviewed refusal: the failure of its premise on its exact input.
CASE_REFUSALS: dict[str, PremiseRefusals] = {
    "model-accept-without-chain-refused": MEMBER_CHAIN_REQUIRED,
    "model-accept-local-namespace-under-creator-chain-refused": MEMBER_CHAIN_REQUIRED,
    "model-accept-standalone-chainless-outside-local-refused": MEMBER_CHAIN_REQUIRED,
    "model-accept-chain-for-another-key-refused": _chain_refused("subject_mismatch"),
    "model-accept-carried-person-leaf-refused": _chain_refused("invalid_shape"),
    # The subject's parent revoked itself: its registered chain is refused at
    # the request, at current evidence.
    "model-mint-grant-after-ancestor-revocation-refused": _chain_refused("revoked"),
}


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def compare(case: Case, run: Run) -> list[str]:
    """Every way ``run`` differs from what ``case`` expects; empty when it agrees."""
    mismatches: list[str] = []
    if case.result == "allowed":
        if run.refusal is not None:
            mismatches.append(
                f"decision: expected allowed, code refused with {run.refusal.describe()}"
            )
    elif run.refusal is None:
        mismatches.append(f"decision: expected refused ({case.premise}), code allowed")
    else:
        expected = CASE_REFUSALS.get(case.id) or REFUSALS.get(case.premise)
        if expected is None:
            mismatches.append(
                f"reason: no reviewed wire refusal for premise {case.premise}; "
                f"code refused with {run.refusal.describe()} {run.refusal.detail!r}"
            )
        elif not expected.matches(run.refusal):
            mismatches.append(
                f"reason: premise {case.premise} expects {expected.describe()}, "
                f"code refused with {run.refusal.describe()}"
            )
    for observation in case.observe:
        label, expected = observation.label(), observation.expected
        before, after = run.before[label], run.after[label]
        if observation.was is not UNSTATED:
            # Format 3 states the value before and after from one model run:
            # both are compared, so the facts that stay are witnessed too.
            if before != observation.was:
                mismatches.append(
                    f"observe {label}: expected before {_json(observation.was)}, "
                    f"read {_json(before)}"
                )
            if after != expected:
                mismatches.append(
                    f"observe {label}: expected after {_json(expected)}, read {_json(after)}"
                )
            continue
        if after != expected:
            mismatches.append(
                f"observe {label}: expected after {_json(expected)}, read {_json(after)}"
            )
        if case.result == "allowed" and before == expected:
            # An observation that already held cannot prove the act's effect.
            mismatches.append(
                f"observe {label}: already {_json(before)} before the act"
            )
        if case.result == "refused" and before != expected:
            mismatches.append(
                f"observe {label}: expected before {_json(expected)}, read {_json(before)}"
            )
    return mismatches
