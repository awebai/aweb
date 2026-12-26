"""A computer says what its agents do, and a member of their team reads it
(docs/agent-state.md)."""

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from awid.id_certificates import encode_id_chain_header
from awid.registry import CachedRegistryClient
from awid.signing import canonical_json_bytes, sign_message
from nacl.signing import SigningKey
from pgdbm import AsyncDatabaseManager
from request_signing import signed_request_headers, team_auth
from test_cross_domain_human_membership import _signer
from test_dashboard import _make_jwt
from test_dashboard_privacy import TEAM, _next_event
from test_identity_grants import _session_keypair
from test_messages_http import _encode_certificate, _make_certificate
from test_person_grant import _Grant
from test_team_admission_requests import (
    PERSON_DOMAIN,
    SERVICE,
    _code,
    _did,
    _issue,
    world,  # noqa: F401
)

from aweb import agent_state, answering_person
from aweb.events import team_events_channel_name
from aweb.routes import agent_states, dashboard

PATH = "/v1/machines/agent-states"


async def _connect(world):  # noqa: F811
    """An agent that the world's computer started, connected to the team."""
    key = SigningKey.generate()
    chain = await _issue(world.machine_chain, world.machine_key, identity=_did(key))
    certificate = _make_certificate(
        world.env.team_sk,
        world.env.team_did,
        _did(key),
        team_id=TEAM,
        alias=f"agent-{uuid4().hex[:8]}",
        identity_scope="local",
        certificate_id=str(uuid4()),
    )
    await world.env.registry.add_certificate(
        certificate, team_key=SigningKey(world.env.team_sk)
    )
    agent = Agent(world, key, _encode_certificate(certificate), chain)
    connected = await agent.request("POST", "/v1/connect", b"{}")
    assert connected.status_code == 200, connected.text
    return agent


class Agent:
    def __init__(self, world, key, certificate, chain):  # noqa: F811
        self.world, self.key, self.did = world, key, _did(key)
        self.certificate, self.chain = certificate, chain

    async def request(self, method, path, body=b""):
        return await self.world.env.client.request(
            method,
            path,
            content=body,
            auth=team_auth(bytes(self.key), self.did, TEAM, self.certificate),
            headers={
                "Content-Type": "application/json",
                "X-AWID-ID-Chain": encode_id_chain_header(self.chain),
            },
        )

    async def live(self, did=None):
        """What this member reads of the agent did, the same in both reads."""
        listed = await self.request("GET", "/v1/agents")
        assert listed.status_code == 200, listed.text
        did = did or self.did
        [one] = [a["live"] for a in listed.json()["agents"] if a["did_key"] == did]
        keyed = await self.request("GET", f"/v1/agents/by-did/{did}")
        assert keyed.json()["live"] == one
        return one


async def _another_computer(world):  # noqa: F811
    """The world as another computer of the same person has it."""
    key = SigningKey.generate()
    registry = world.env.app.state.awid_registry_client
    machine = await registry.register_did(_did(key), bytes(key))
    chain = await _issue(world.person.chain, world.person_key, identity=machine.did_aw)
    await registry.register_id_certificate(
        chain, signer=_signer(key), expected_head=None, invitation_id=None
    )
    return replace(
        world, machine_key=key, machine_id=machine.did_aw, machine_chain=chain
    )


async def _report(world, *entries, whole=False, change=lambda r: None, key=None):  # noqa: F811
    report = {
        "machine": {
            "id": world.machine_id,
            "did_key": _did(world.machine_key),
            "domain": PERSON_DOMAIN,
        },
        "service_url": SERVICE,
        "made_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "whole": whole,
        "agents": list(entries),
    }
    change(report)
    text = canonical_json_bytes(report).decode()
    signature = sign_message(
        bytes(key or world.machine_key), b"aweb.agent-states/1\n" + text.encode()
    )
    return await world.env.client.post(
        PATH, json={"report": text, "signature": signature}
    )


@pytest.fixture(autouse=True)
def reports_follow_at_once(monkeypatch):
    monkeypatch.setattr(agent_states, "REPORTS_APART", timedelta(0))


def _said(agent, state):
    return {"agent": agent.did, "state": state}


@pytest.mark.asyncio
async def test_a_member_sees_an_agent_go_from_idle_to_working_to_needs_you(world):  # noqa: F811
    agent, other = await _connect(world), await _connect(world)
    assert await other.live(agent.did) == {
        "state": "unknown",
        "state_read": False,
        "state_at": None,
        "machine": None,
    }
    for state in ("idle", "working", "needs-you"):
        answered = await _report(world, _said(agent, state))
        assert answered.status_code == 200, answered.text
        assert answered.json() == {
            "next_within": 300,
            "send_whole": state == "idle",
            "not_taken": [],
            "takes": ["runs"],
        }
        live = await other.live(agent.did)
        assert (live["state"], live["state_read"]) == (state, True)
        assert live["machine"] == {"id": world.machine_id, "offline_since": None}

    # Neither a sign of life nor the same state again moves its time.
    for entries in ((), (_said(agent, "needs-you"),)):
        assert (await _report(world, *entries)).status_code == 200
        assert await other.live(agent.did) == live

    # It runs, and nothing says whether it works: not "idle".
    assert (await _report(world, _said(agent, None))).status_code == 200
    live = await other.live(agent.did)
    assert (live["state"], live["state_read"]) == ("unknown", False)


@pytest.mark.asyncio
async def test_a_silent_computers_agents_are_not_known_until_it_speaks(
    world,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setattr(agent_states, "NEXT_WITHIN", 3)
    agent = await _connect(world)
    await _report(world, _said(agent, "working"))
    before = await agent.live()
    assert before["state"] == "working"
    await asyncio.sleep(6.1)

    live = await agent.live()
    assert live.pop("machine")["offline_since"] is not None
    assert live == {
        "state": "unknown",
        "state_read": True,
        "state_at": None,
        "last_known": {"state": "working", "state_at": before["state_at"]},
    }
    # A sign of life is enough.
    assert (await _report(world)).status_code == 200
    assert await agent.live() == before


@pytest.mark.asyncio
async def test_a_whole_report_drops_what_it_does_not_name(world):  # noqa: F811
    stays, goes = await _connect(world), await _connect(world)
    first = await _report(world, _said(stays, "idle"), _said(goes, "idle"), whole=True)
    assert first.json()["send_whole"] is False
    await _report(world, _said(stays, "idle"), whole=True)
    assert (await stays.live())["state"] == "idle"
    assert (await stays.live(goes.did))["machine"] is None


@pytest.mark.asyncio
async def test_a_computer_speaks_only_for_its_own_agents(world):  # noqa: F811
    own = await _connect(world)
    theirs = await _connect(await _another_computer(world))

    stranger = SigningKey.generate()
    answered = await _report(
        world,
        _said(own, "idle"),
        _said(theirs, "failed"),
        {"agent": _did(stranger), "state": "idle"},
    )
    assert answered.status_code == 200, answered.text
    assert answered.json()["not_taken"] == [
        {"agent": theirs.did, "code": "not_this_computers"},
        {"agent": _did(stranger), "code": "agent_not_found"},
    ]
    assert (await own.live(theirs.did))["machine"] is None


@pytest.mark.asyncio
async def test_what_is_refused_costs_no_registry_question(world, monkeypatch):  # noqa: F811
    agent = await _connect(world)
    registry = world.env.app.state.awid_registry_client
    asked = []
    evidence = type(registry).id_chain_evidence

    async def counted(*args, **kwargs):
        asked.append(args)
        return await evidence(*args, **kwargs)

    monkeypatch.setattr(type(registry), "id_chain_evidence", counted)
    idle = _said(agent, "idle")
    now = datetime.now(UTC)

    def at(moment):
        return lambda r: r.update(made_at=moment.isoformat().replace("+00:00", "Z"))

    for status, code, answered in (
        (403, "invalid_signature", _report(world, idle, key=SigningKey.generate())),
        (
            422,
            "service_url_mismatch",
            _report(
                world, idle, change=lambda r: r.update(service_url="https://x.test")
            ),
        ),
        (
            422,
            "clock_wrong",
            _report(world, idle, change=at(now - timedelta(seconds=40))),
        ),
        (422, "validation_error", _report(world, idle, idle)),
        (422, "validation_error", _report(world, {**idle, "grant": str(uuid4())})),
        (422, "validation_error", _report(world, {**idle, "state": "asleep"})),
        (404, "machine_unknown", _report(world)),
        (
            403,
            "machine_invalid",
            _report(
                world,
                idle,
                change=lambda r: r["machine"].update(domain="elsewhere.test"),
            ),
        ),
        (
            404,
            "machine_unknown",
            _report(world, {"agent": _did(SigningKey.generate()), "state": "idle"}),
        ),
    ):
        answered = await answered
        assert (answered.status_code, _code(answered)) == (status, code), answered.text
        if code == "clock_wrong":
            assert answered.json()["detail"]["service_time"]
    large = await world.env.client.post(PATH, content=b" " * 262145)
    assert (large.status_code, _code(large)) == (413, "report_too_large")
    assert asked == []
    assert (
        await world.env.db.fetch_value("SELECT count(*) FROM {{tables.machines}}") == 0
    )

    # One question, and none more within the hour.
    monkeypatch.setattr(agent_states, "REPORTS_APART", timedelta(seconds=5))
    assert (await _report(world, idle)).status_code == 200
    soon = await _report(world, idle)
    assert (soon.status_code, _code(soon)) == (429, "too_many_reports")
    assert soon.headers["Retry-After"] == "5"
    again = await _report(world, idle, change=at(now - timedelta(seconds=1)))
    assert (again.status_code, _code(again)) == (409, "report_not_newer")
    monkeypatch.setattr(agent_states, "REPORTS_APART", timedelta(0))
    assert (await _report(world, idle)).status_code == 200
    assert len(asked) == 1
    # Whoever names another domain for it is not worth a question either.
    elsewhere = {"id": world.machine_id, "domain": "elsewhere.test"}
    for entries in ((), (idle,)):
        stranger_key = SigningKey.generate()
        elsewhere["did_key"] = _did(stranger_key)
        refused = await _report(
            world,
            *entries,
            change=lambda r: r.update(machine=elsewhere),
            key=stranger_key,
        )
        assert (refused.status_code, _code(refused)) == (403, "machine_invalid")
    assert len(asked) == 1
    monkeypatch.setattr(agent_states, "CHECKED_FOR", timedelta(0))
    assert (await _report(world, idle)).status_code == 200
    assert len(asked) == 2


@pytest.mark.asyncio
async def test_the_same_state_again_writes_nothing_for_the_agent(world):  # noqa: F811
    agent = await _connect(world)
    await _report(world, _said(agent, "idle"))
    read = "SELECT xmin::text || ' ' || xmax::text || ' ' || ctid::text FROM {{tables.agent_states}}"
    before = await world.env.db.fetch_value(read)
    assert (await _report(world, _said(agent, "idle"), whole=True)).status_code == 200
    assert await world.env.db.fetch_value(read) == before


async def _run(world, subject):  # noqa: F811
    """A run of the permanent agent subject, under a grant of its own."""
    signing_key, did_key = _session_keypair()
    minted = await subject.request(
        "POST",
        "/v1/identity-grants",
        json.dumps({"grant_did_key": did_key, "scopes": ["mail.read"]}).encode(),
    )
    assert minted.status_code == 200, minted.text
    return _Grant(world.env, minted.json()["grant_id"], signing_key, did_key)


@pytest.mark.asyncio
async def test_a_permanent_agents_run_and_its_computer_have_to_agree(
    world,  # noqa: F811
    monkeypatch,
):
    reader = await _connect(world)
    subject = Agent(
        world, world.person_key, world.person.team_certificate, world.person.chain
    )
    run = await _run(world, subject)
    entry = {"grant": run.grant_id, "state": "working"}

    async def name(machine):
        return await run.request("PUT", "/v1/agents/me/machine", {"machine": machine})

    assert _code(await _report(world, entry)) == "machine_unknown"
    for _ in range(2):
        assert (await name(world.machine_id)).status_code == 200
    taken = await name("did:aw:another")
    assert (taken.status_code, _code(taken)) == (409, "machine_already_named")
    alone = await reader.request(
        "PUT",
        "/v1/agents/me/machine",
        json.dumps({"machine": world.machine_id}).encode(),
    )
    assert (alone.status_code, _code(alone)) == (403, "grant_required")

    answered = await _report(world, entry)
    assert answered.json()["not_taken"] == [], answered.text

    async def state():
        read = await reader.request("GET", f"/v1/agents/by-did/{subject.did}")
        assert read.status_code == 200, read.text
        return read.json()["live"]["state"]

    def ended_for_long(long):
        for module in (agent_state, agent_states):
            monkeypatch.setattr(module, "GRANT_ENDED_SECONDS", 0 if long else 900)

    assert await state() == "working"
    ended = await subject.request("POST", f"/v1/identity-grants/{run.grant_id}/revoke")
    assert ended.status_code == 200, ended.text
    # A run that ended with no word is not "working" for ever.
    ended_for_long(True)
    assert await state() == "unknown"
    late = await _report(world, {**entry, "state": "lost"})
    assert late.json()["not_taken"][0]["code"] == "agent_not_found"
    # How it ended may be said for 15 minutes, and stays.
    ended_for_long(False)
    ending = await _report(world, {**entry, "state": "lost"})
    assert ending.json()["not_taken"] == [], ending.text
    ended_for_long(True)
    assert await state() == "lost"

    # A newer run counts, also before it has said anything and after it ended
    # with no word: not what the one before it said.
    newer = await _run(world, subject)
    named = await newer.request(
        "PUT", "/v1/agents/me/machine", {"machine": world.machine_id}
    )
    assert named.status_code == 200, named.text
    assert await state() == "unknown"
    await _report(world, {"grant": newer.grant_id, "state": "working"})
    assert await state() == "working"
    await subject.request("POST", f"/v1/identity-grants/{newer.grant_id}/revoke")
    assert await state() == "unknown"


@pytest.mark.asyncio
async def test_a_team_that_cannot_be_read_spoils_no_other_state(
    world,  # noqa: F811
    monkeypatch,
):
    agent = await _connect(world)
    subject = Agent(
        world, world.person_key, world.person.team_certificate, world.person.chain
    )
    run = await _run(world, subject)
    named = await run.request(
        "PUT", "/v1/agents/me/machine", {"machine": world.machine_id}
    )
    assert named.status_code == 200, named.text
    entries = [{"grant": run.grant_id, "state": "working"}, _said(agent, "idle")]
    assert (await _report(world, *entries)).json()["not_taken"] == []

    asked = []

    async def away(*_, **__):
        asked.append(1)
        raise answering_person._unavailable()

    monkeypatch.setattr(agent_states, "resolve_answering_person", away)
    entries = [{"grant": run.grant_id, "state": "idle"}, _said(agent, "working")]
    answered = await _report(world, *entries, whole=True)
    assert answered.status_code == 200, answered.text
    assert answered.json()["not_taken"] == [
        {"grant": run.grant_id, "code": "team_not_read"}
    ]
    kept = await world.env.db.fetch_all(
        "SELECT state FROM {{tables.agent_states}} ORDER BY state"
    )
    assert [row["state"] for row in kept] == ["working", "working"]
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_a_computer_silent_for_a_month_is_forgotten(world, monkeypatch):  # noqa: F811
    agent = await _connect(world)
    for computer in (await _another_computer(world), await _another_computer(world)):
        reported = await _report(computer, _said(await _connect(computer), "idle"))
        assert reported.status_code == 200, reported.text
    monkeypatch.setattr(agent_states, "FORGET_AT_ONCE", 1)
    left = "SELECT count(*) FROM {{tables.machines}}"
    monkeypatch.setattr(agent_states, "FORGOTTEN_AFTER", timedelta(0))
    # Once a day, in batches: the reports that follow a full one go on.
    del world.env.app.state.machines_forgotten_at
    for kept in (2, 1, 1):
        reported = await _report(world, _said(agent, "idle"))
        assert reported.status_code == 200, reported.text
        assert await world.env.db.fetch_value(left) == kept
    assert (await agent.live())["state"] == "idle"


@pytest.mark.asyncio
async def test_an_open_page_is_told_that_states_changed(world, monkeypatch):  # noqa: F811
    env = world.env
    agents = [await _connect(world) for _ in range(3)]
    monkeypatch.setattr(dashboard, "STATES_GATHERED_SECONDS", 4.0)
    monkeypatch.setattr(dashboard, "DASHBOARD_PUBSUB_POLL_SECONDS", 0.05)
    headers = {"X-Dashboard-Token": _make_jwt([TEAM])}
    path = f"/v1/teams/{TEAM}/events/stream"
    barrier = {"type": "test.states.barrier"}

    async def told(lines):
        """What the stream says until the barrier, sent after the gathering."""
        await asyncio.sleep(4.5)
        await env.redis.publish(team_events_channel_name(TEAM), json.dumps(barrier))
        events = []
        while (event := await _next_event(lines)) != barrier:
            events.append(event)
        # Agents come online meanwhile, which the same stream says.
        return [
            (event["type"], event["team_id"])
            for event in events
            if event["type"] != "agent.online"
        ]

    changed = ("agent.states_changed", TEAM)
    runs = ("automation.runs_changed", TEAM)
    async with env.client.stream("GET", path, headers=headers) as stream:
        lines = stream.aiter_lines()
        for opening in ("connected", "snapshot"):
            assert (await _next_event(lines))["type"] == opening

        await _report(world, *(_said(agent, "idle") for agent in agents))
        assert await told(lines) == [changed]
        # Nothing new, nothing said.
        await _report(world, _said(agents[0], "idle"))
        assert await told(lines) == []
        # Several changes in the time are one more line after the first.
        for state in ("working", "idle", "working"):
            await _report(world, _said(agents[0], state))
        assert await told(lines) == [changed, changed]
        # Its team's automations are gathered and told the same way.
        automation = {
            "team": TEAM,
            "name": "nightly",
            "commit": "c" * 40,
            "when": {"kind": "always"},
            "soul": "librarian",
            "soul_description": None,
            "harness": None,
            "owner": "did:aw:ana",
        }
        for _ in range(2):
            await _report(
                world, change=lambda report: report.update(automations=[automation])
            )
        assert await told(lines) == [runs]
        # A computer that was silent speaks again.
        monkeypatch.setattr(agent_states, "NEXT_WITHIN", 1)
        await _report(world)
        assert await told(lines) == []
        await _report(world)
        assert await told(lines) == [changed, runs]

    # No report tells of a silent computer, so a stream says it unasked.
    monkeypatch.setattr(dashboard, "STATES_READ_AGAIN_SECONDS", (4.0, 4.4))
    async with env.client.stream("GET", path, headers=headers) as stream:
        lines = stream.aiter_lines()
        for opening in ("connected", "snapshot"):
            assert (await _next_event(lines))["type"] == opening
        assert set(await told(lines)) == {changed, runs}


@pytest.mark.asyncio
async def test_a_teams_states_are_one_query(world, monkeypatch):  # noqa: F811
    agents = [await _connect(world) for _ in range(5)]
    await _report(world, *(_said(agent, "idle") for agent in agents))
    asked = []
    read = AsyncDatabaseManager.fetch_all

    async def counted(self, query, *args, **kwargs):
        if "agent_states}}" in query:
            asked.append(query)
        return await read(self, query, *args, **kwargs)

    monkeypatch.setattr(AsyncDatabaseManager, "fetch_all", counted)
    listed = await agents[0].request("GET", "/v1/agents")
    assert [
        agent["live"]["state"]
        for agent in listed.json()["agents"]
        if agent["did_key"] in {agent.did for agent in agents}
    ] == ["idle"] * 5
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_strangers_cost_a_computers_registry_one_question_a_minute(world):  # noqa: F811
    """What the service asks names the computer and not the key, and its answer
    is kept: neither do strangers ask more, nor do they hold up the computer."""
    env = world.env
    agent = await _connect(world)
    registry = env.app.state.awid_registry_client
    asked = []

    class Counting(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            if request.url.path == "/v1/id-certificates/status":
                asked.append(request.content)
            return await env.registry.transport.handle_async_request(request)

    env.app.state.awid_registry_client = CachedRegistryClient(
        redis_client=env.redis,
        registry_url=registry.registry_url,
        service_token=registry.service_token,
        transport=Counting(),
        domain_verifier=env.registry.namespace_authority,
    )
    for _ in range(3):
        key = SigningKey.generate()
        refused = await _report(
            world,
            _said(agent, "failed"),
            change=lambda r: r["machine"].update(did_key=_did(key)),
            key=key,
        )
        assert (refused.status_code, _code(refused)) == (403, "machine_invalid")
    taken = await _report(world, _said(agent, "idle"))
    assert taken.status_code == 200, taken.text
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_a_person_reads_which_computers_their_permanent_agent_ran_on(
    world,  # noqa: F811
):
    """Its key may be on each of them, though it came through none."""
    agent = await _connect(world)
    permanent = await _connect(
        replace(world, machine_key=world.person_key, machine_chain=world.person.chain)
    )
    for computer in ("did:aw:one", "did:aw:two", "did:aw:one"):
        run = await _run(world, permanent)
        named = await run.request("PUT", "/v1/agents/me/machine", {"machine": computer})
        assert named.status_code == 200, named.text

    path = "/v1/agents/mine"
    person = world.person.chain["certificates"][-1]["certificate"]["id"]
    read = await world.env.client.get(
        path,
        headers={
            **signed_request_headers(
                bytes(world.person_key),
                _did(world.person_key),
                audience=str(world.env.client.base_url).rstrip("/"),
                path=path,
                did_aw=person,
            ),
            "X-AWEB-DID-AW": person,
        },
    )

    assert read.status_code == 200, read.text
    assert {
        one["did_key"]: (one["computer"], one["ran_on"])
        for one in read.json()["agents"]
    } == {
        agent.did: (world.machine_id, []),
        permanent.did: (None, ["did:aw:one", "did:aw:two"]),
    }


@pytest.mark.asyncio
async def test_a_computer_says_the_state_of_an_agent_that_its_agent_started(
    world,  # noqa: F811
):
    """At any depth it came through that computer; the agent between is none."""
    between = SigningKey.generate()
    registry = world.env.app.state.awid_registry_client
    registered = await registry.register_did(_did(between), bytes(between))
    chain = await _issue(
        world.machine_chain, world.machine_key, identity=registered.did_aw
    )
    await registry.register_id_certificate(
        chain, signer=_signer(between), expected_head=None, invitation_id=None
    )
    under = replace(
        world, machine_key=between, machine_id=registered.did_aw, machine_chain=chain
    )
    agent = await _connect(under)

    assert _code(await _report(under, _said(agent, "idle"))) == "machine_unknown"
    taken = await _report(world, _said(agent, "idle"))

    assert taken.json()["not_taken"] == [], taken.text
    assert (await agent.live())["machine"]["id"] == world.machine_id
