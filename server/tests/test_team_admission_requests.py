"""A member's machine asks the holder of its team's key to admit an agent, and
the service carries the request to the holder and the answer back."""

import base64
import hashlib
import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from nacl.signing import SigningKey

from awid.did import did_from_public_key
from awid.id_certificates import (
    encode_id_chain_header,
    id_certificate_id,
    sign_id_certificate,
)
from awid.registry import CachedRegistryClient
from awid.signing import canonical_json_bytes, sign_message
from test_cross_domain_human_membership import _enroll_and_admit, _signer
from test_dashboard_privacy import TEAM, TEAM_NAME, privacy_stack
from test_messages_http import _encode_certificate, _make_certificate

SERVICE = "https://aweb.example.test"
PERSON_DOMAIN = "people.test"
PATH = "/v1/teams/admission-requests"


def _did(key):
    return did_from_public_key(bytes(key.verify_key))


def _at(moment):
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


async def _issue(chain, parent_key, *, identity, kind="agent"):
    """chain with one certificate more, for identity under its last one."""
    parent = chain["certificates"][-1]["certificate"]
    signed = await sign_id_certificate(
        {
            "v": 1,
            "type": "aweb.id-certificate",
            "kind": kind,
            "id": identity,
            "domain": parent["domain"],
            "parent": {"kind": "identity", "id": parent["id"]},
            "issuer_key": _did(parent_key),
            "issued_at": _at(datetime.now(UTC)),
        },
        signer=_signer(parent_key),
    )
    return {**chain, "certificates": [*chain["certificates"], signed]}


@dataclass
class World:
    env: object
    person: object
    person_key: SigningKey
    machine_key: SigningKey
    machine_id: str
    machine_chain: dict

    async def agent(self, key=None, *, parent_key=None, chain=None):
        key = key or SigningKey.generate()
        chain = await _issue(
            chain or self.machine_chain,
            parent_key or self.machine_key,
            identity=_did(key),
        )
        return _did(key), encode_id_chain_header(chain)

    async def request(
        self, agent=None, *, at=None, change=lambda request: None, key=None
    ):
        """The exact bytes a machine posts to ask for agent."""
        did_key, id_chain = agent or await self.agent()
        at = at or datetime.now(UTC)
        request = {
            "made_at": _at(at),
            "ends_at": _at(at + timedelta(seconds=60)),
            "team": {
                "namespace": "example.test",
                "name": TEAM_NAME,
                "did_key": self.env.team_did,
                "registry_url": "http://registry.test",
                "server_url": SERVICE,
            },
            "person": self.person.stable_id,
            "machine": {
                "id": self.machine_id,
                "did_key": _did(self.machine_key),
                "domain": PERSON_DOMAIN,
                "registry_url": "http://registry.test",
            },
            "agent": {"did_key": did_key, "name": "seat", "id_chain": id_chain},
            "membership": base64.b64encode(
                json.dumps({"certificate": self.person.team_certificate}).encode()
            ).decode(),
        }
        change(request)
        text = canonical_json_bytes(request).decode()
        return canonical_json_bytes(
            {
                "request": text,
                "signature": sign_message(
                    bytes(key or self.machine_key),
                    b"aweb.team-admission-request/1\n" + text.encode(),
                ),
            }
        )

    async def member(self, *, scope="local"):
        """An agent of the team: its key, and its certificate as it carries it."""
        key = SigningKey.generate()
        certificate = _make_certificate(
            self.env.team_sk,
            self.env.team_did,
            _did(key),
            team_id=TEAM,
            alias=f"agent-{uuid4().hex[:8]}",
            identity_scope=scope,
            certificate_id=str(uuid4()),
        )
        await self.env.registry.add_certificate(
            certificate, team_key=SigningKey(self.env.team_sk)
        )
        return key, certificate["certificate_id"], _encode_certificate(certificate)

    def leave(
        self,
        member,
        *,
        key=None,
        opens=b"aweb.team-leave-request/1\n",
        change=lambda leave: None,
    ):
        """The exact bytes an agent posts to leave its team."""
        own, _, certificate = member
        at = datetime.now(UTC)
        leave = {
            "made_at": _at(at),
            "ends_at": _at(at + timedelta(seconds=60)),
            "team": {
                "namespace": "example.test",
                "name": TEAM_NAME,
                "did_key": self.env.team_did,
                "registry_url": "http://registry.test",
                "server_url": SERVICE,
            },
            "certificate": certificate,
        }
        change(leave)
        text = canonical_json_bytes(leave).decode()
        return canonical_json_bytes(
            {
                "leave": text,
                "signature": sign_message(bytes(key or own), opens + text.encode()),
            }
        )

    async def ask(self, signed):
        return await self.env.client.post(PATH, content=signed)

    def signed(self, kind, value, key=None):
        text = canonical_json_bytes(value).decode()
        return text, sign_message(
            key or self.env.team_sk, f"aweb.team-admission-{kind}/1\n{text}".encode()
        )

    async def hold(self, *answers, change=lambda listed: None, key=None):
        listed = {
            "team_id": TEAM,
            "service_url": SERVICE,
            "holder": "Ada",
            "made_at": _at(datetime.now(UTC)),
        }
        change(listed)
        text, signature = self.signed("list", listed, key)
        return await self.env.client.post(
            PATH + "/holder",
            json={"statement": text, "signature": signature, "answers": list(answers)},
        )

    def answer(self, signed, *, key=None, **change):
        text, signature = self.signed(
            "answer",
            {
                "team_id": TEAM,
                "service_url": SERVICE,
                "request_sha256": hashlib.sha256(signed).hexdigest(),
                "certificate": "the certificate",
                **change,
            },
            key,
        )
        return {"answer": text, "signature": signature}


@pytest_asyncio.fixture
async def world(shared_test_pool, monkeypatch):
    monkeypatch.setenv("AWEB_DISCOVERY_ORIGIN", SERVICE)
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        registry = env.app.state.awid_registry_client
        person_key, machine_key = SigningKey.generate(), SigningKey.generate()
        person = await _enroll_and_admit(
            env, registry, domain=PERSON_DOMAIN, alias="bob", key=person_key
        )
        machine = await registry.register_did(_did(machine_key), bytes(machine_key))
        chain = await _issue(person.chain, person_key, identity=machine.did_aw)
        await registry.register_id_certificate(
            chain, signer=_signer(machine_key), expected_head=None, invitation_id=None
        )
        yield World(env, person, person_key, machine_key, machine.did_aw, chain)


def _code(response):
    detail = response.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else detail


@pytest.mark.asyncio
async def test_the_holder_takes_a_request_and_its_machine_reads_the_answer(world):
    signed = await world.request()

    waiting = await world.ask(signed)
    assert waiting.status_code == 200, waiting.text
    assert waiting.json()["answer"] is None
    assert waiting.json()["holder"] is None

    # The holder gets the machine's own bytes, and is named from now on.
    held = await world.hold()
    assert held.status_code == 200, held.text
    assert [r.encode() for r in held.json()["requests"]] == [signed]
    asked_again = await world.ask(signed)
    assert (asked_again.json()["answer"], asked_again.json()["holder"]) == (None, "Ada")
    assert len((await world.hold()).json()["requests"]) == 1

    answer = world.answer(signed)
    answered = await world.hold(answer)
    assert answered.status_code == 200, answered.text
    assert answered.json()["requests"] == []
    assert (await world.ask(signed)).json()["answer"] == answer
    # The first answer stands.
    await world.hold(world.answer(signed, certificate="another"))
    assert (await world.ask(signed)).json()["answer"] == answer


@pytest.mark.asyncio
async def test_a_request_ends_and_its_answer_is_still_read(world):
    agent = await world.agent()
    now = (await world.env.db.fetch_value("SELECT clock_timestamp()")).replace(
        microsecond=0
    )
    deadline = now + timedelta(seconds=2)
    signed = await world.request(
        agent, at=now, change=lambda request: request.update(ends_at=_at(deadline))
    )
    assert (await world.ask(signed)).status_code == 200
    await world.env.db.fetch_value(
        "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM $1::timestamptz - clock_timestamp())))",
        deadline,
    )

    assert (await world.hold()).json()["requests"] == []
    answer = world.answer(signed)
    await world.hold(answer)
    assert (await world.ask(signed)).json()["answer"] == answer

    # The agent's next request takes its place.
    again = await world.request(agent, change=lambda r: r["agent"].update(name="other"))
    assert (await world.ask(again)).json()["answer"] is None
    assert [r.encode() for r in (await world.hold()).json()["requests"]] == [again]
    assert (
        await world.env.db.fetch_value(
            "SELECT count(*) FROM {{tables.team_admission_requests}}"
        )
        == 1
    )


@pytest.mark.asyncio
async def test_only_a_current_members_machine_may_ask(world):
    now = datetime.now(UTC)
    stranger = SigningKey.generate()
    under_machine = SigningKey.generate()
    deeper = await _issue(
        world.machine_chain, world.machine_key, identity=_did(under_machine)
    )

    async def refused(signed, status, code):
        response = await world.ask(signed)
        assert (response.status_code, _code(response)) == (status, code), response.text

    await refused(b"{}", 422, "validation_error")
    await refused(
        await world.request(change=lambda r: r.update(path="/home/bob")),
        422,
        "validation_error",
    )
    await refused(
        await world.request(
            change=lambda r: r.update(ends_at=_at(now + timedelta(hours=1)))
        ),
        422,
        "validation_error",
    )
    for wrong in (timedelta(minutes=5), -timedelta(minutes=5)):
        await refused(await world.request(at=now + wrong), 422, "clock_wrong")
    await refused(await world.request(key=stranger), 403, "invalid_signature")
    await refused(
        await world.request(change=lambda r: r["team"].update(name="nobody")),
        404,
        "team_not_found",
    )
    await refused(
        await world.request(
            change=lambda r: r["team"].update(server_url="https://elsewhere.test")
        ),
        422,
        "service_url_mismatch",
    )
    await refused(
        await world.request(change=lambda r: r["team"].update(did_key=_did(stranger))),
        403,
        "team_key_mismatch",
    )
    # A machine that signs with a key no certificate gives it.
    await refused(
        await world.request(
            change=lambda r: r["machine"].update(did_key=_did(stranger)), key=stranger
        ),
        403,
        "not_the_members_agent",
    )
    # An agent of an agent of the machine.
    await refused(
        await world.request(await world.agent(parent_key=under_machine, chain=deeper)),
        403,
        "not_the_members_agent",
    )
    await refused(
        await world.request(
            await world.agent(parent_key=under_machine, chain=deeper),
            change=lambda r: r["machine"].update(
                id=_did(under_machine), did_key=_did(under_machine)
            ),
            key=under_machine,
        ),
        403,
        "not_the_members_agent",
    )
    # Another agent, or another machine, than the chain's.
    await refused(
        await world.request(change=lambda r: r["agent"].update(did_key=_did(stranger))),
        403,
        "not_the_members_agent",
    )
    await refused(
        await world.request(change=lambda r: r["machine"].update(id=_did(stranger))),
        403,
        "not_the_members_agent",
    )
    # A machine of another person than the member.
    await refused(
        await world.request(change=lambda r: r.update(person=world.machine_id)),
        403,
        "not_the_members_agent",
    )
    assert (await world.hold()).json()["requests"] == []

    # A machine the person has removed.
    registry = world.env.app.state.awid_registry_client
    await registry.revoke_id_certificate(
        PERSON_DOMAIN,
        world.machine_id,
        signer=_signer(world.machine_key),
        expected_head=id_certificate_id(
            world.machine_chain["certificates"][-1]["certificate"]
        ),
    )
    await refused(await world.request(), 403, "not_the_members_agent")


@pytest.mark.asyncio
async def test_a_member_who_has_left_may_not_ask(world):
    certificate = json.loads(base64.b64decode(world.person.team_certificate))
    await world.env.app.state.awid_registry_client.revoke_team_certificate(
        "example.test",
        TEAM_NAME,
        team_controller_signing_key=world.env.team_sk,
        certificate_id=certificate["certificate_id"],
    )
    response = await world.ask(await world.request())
    assert (response.status_code, _code(response)) == (403, "not_a_member")


@pytest.mark.asyncio
async def test_a_member_whose_key_is_not_the_persons_may_not_ask(world):
    """A certificate of the team's for somebody else does not carry a machine
    of this person's."""
    env = world.env
    other = await _enroll_and_admit(
        env,
        env.app.state.awid_registry_client,
        domain="others.test",
        alias="carol",
        key=SigningKey.generate(),
    )
    response = await replace(
        world, person=replace(other, stable_id=world.person.stable_id)
    ).ask(
        await replace(
            world, person=replace(other, stable_id=world.person.stable_id)
        ).request()
    )
    assert (response.status_code, _code(response)) == (403, "not_the_members_agent")


@pytest.mark.asyncio
async def test_only_the_teams_key_takes_requests_and_answers(world):
    signed = await world.request()
    assert (await world.ask(signed)).status_code == 200
    stranger = bytes(SigningKey.generate())

    async def refused(response, status, code):
        assert (response.status_code, _code(response)) == (status, code), response.text
        assert (await world.ask(signed)).json()["answer"] is None

    await refused(await world.hold(key=stranger), 403, "invalid_signature")
    await refused(
        await world.hold(world.answer(signed, key=stranger)), 403, "invalid_signature"
    )
    # A list is no answer, nor an answer a list.
    text, signature = world.signed("list", json.loads(world.answer(signed)["answer"]))
    await refused(
        await world.hold({"answer": text, "signature": signature}),
        403,
        "invalid_signature",
    )
    await refused(
        await world.hold(world.answer(signed, team_id="other:example.test")),
        422,
        "validation_error",
    )
    await refused(
        await world.hold(world.answer(signed, service_url="https://elsewhere.test")),
        422,
        "validation_error",
    )
    await refused(
        await world.hold(
            change=lambda r: r.update(service_url="https://elsewhere.test")
        ),
        422,
        "service_url_mismatch",
    )
    await refused(
        await world.hold(
            change=lambda r: r.update(
                made_at=_at(datetime.now(UTC) - timedelta(minutes=2))
            )
        ),
        422,
        "clock_wrong",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer", [b"<html>", b"[]"], ids=["not JSON", "not an object"]
)
async def test_a_members_registry_that_answers_badly_cannot_be_read(world, answer):
    home = world.env.app.state.awid_registry_client
    answered = []

    async def answering(request):
        if request.url.path != "/v1/id-certificates/status":
            return await home.transport.handle_async_request(request)
        answered.append(request)
        return httpx.Response(200, content=answer)

    # The client a server runs with.
    caching = CachedRegistryClient(
        home.registry_url,
        world.env.app.state.redis,
        transport=httpx.MockTransport(answering),
        service_token=home.service_token,
        domain_verifier=home._domain_verifier,
    )
    world.env.app.state.awid_registry_client = caching
    try:
        response = await world.ask(await world.request())
    finally:
        world.env.app.state.awid_registry_client = home
        await caching.aclose()
    assert answered
    assert (response.status_code, _code(response)) == (503, "registry_unavailable")


@pytest.mark.asyncio
async def test_an_agent_asks_to_leave_with_its_own_key(world):
    agent = await world.member()
    signed = world.leave(agent)
    waiting = await world.ask(signed)
    assert waiting.status_code == 200, waiting.text
    assert [r.encode() for r in (await world.hold()).json()["requests"]] == [signed]
    answer = world.answer(signed)
    await world.hold(answer)
    assert (await world.ask(signed)).json()["answer"] == answer

    async def refused(signed, status, code):
        response = await world.ask(signed)
        assert (response.status_code, _code(response)) == (status, code), response.text

    other = await world.member()
    await refused(world.leave(other, key=agent[0]), 403, "invalid_signature")
    await refused(
        world.leave(other, opens=b"aweb.team-admission-request/1\n"),
        403,
        "invalid_signature",
    )
    await refused(
        world.leave(
            other, change=lambda leave: leave["team"].update(did_key=_did(agent[0]))
        ),
        403,
        "team_key_mismatch",
    )
    # A person leaves for themselves.
    await refused(world.leave(await world.member(scope="global")), 403, "not_a_member")
    both = {**json.loads(world.leave(other)), **json.loads(await world.request())}
    await refused(canonical_json_bytes(both), 422, "validation_error")
    await refused(b'{"signature": "x"}', 422, "validation_error")

    await world.env.app.state.awid_registry_client.revoke_team_certificate(
        "example.test",
        TEAM_NAME,
        team_controller_signing_key=world.env.team_sk,
        certificate_id=other[1],
    )
    await refused(world.leave(other), 403, "not_a_member")
