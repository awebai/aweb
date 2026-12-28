"""A computer says which automations it runs, and their runs; a member of the team
reads them (docs/automation-runs.md)."""

import json
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import pytest
from test_agent_states import (
    Agent,
    _another_computer,
    _connect,
    _report,
    _run,
    _said,
)
from test_agent_states import reports_follow_at_once as reports_follow_at_once
from test_dashboard_privacy import TEAM
from test_team_admission_requests import _code, world  # noqa: F401

from aweb import answering_person, automation_runs
from aweb.routes import agent_states
from aweb.team_admission import admit_team

NIGHTLY = {
    "team": TEAM,
    "name": "nightly",
    "commit": "c" * 40,
    "when": {"kind": "schedule", "cron": "0 6 * * *", "tz": "Europe/Madrid"},
    "soul": "librarian",
    "soul_description": "Keeps the knowledge in order.",
    "harness": "codex",
    "owner": "did:aw:ana",
}


def _id(number):
    return f"{number:024x}"


def _at(minutes_ago=0):
    return (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat()


def _run_of(number, automation="nightly", ago=0, **subject):
    return {
        "id": _id(number),
        "team": TEAM,
        "automation": automation,
        "started_at": _at(ago),
        "cause": {"kind": "schedule", "at": _at(ago)},
        **subject,
    }


async def _say(
    world,  # noqa: F811
    *entries,
    automations=None,
    runs=None,
    reported=None,
    whole=False,
):
    def change(report):
        if automations is not None:
            report["automations"] = automations
        if runs is not None:
            report["runs"] = runs
        if reported is not None:
            report["automations_reported"] = reported

    answered = await _report(world, *entries, whole=whole, change=change)
    assert answered.status_code == 200, answered.text
    assert answered.json()["takes"] == ["runs"]
    return answered.json()["not_taken"]


async def _automations(reader):
    read = await reader.request("GET", "/v1/automations")
    assert read.status_code == 200, read.text
    return {one["name"]: one for one in read.json()["automations"]}


async def _runs(world, reader, name="nightly"):  # noqa: F811
    query = urlencode({"automation": name, "machine": world.machine_id})
    read = await reader.request("GET", f"/v1/automations/runs?{query}")
    assert read.status_code == 200, read.text
    return read.json()["runs"]


@pytest.mark.asyncio
async def test_a_team_reads_its_automations_and_how_each_run_ended(world):  # noqa: F811
    reader, one, two = [await _connect(world) for _ in range(3)]
    assert await _automations(reader) == {}
    runs = [
        _run_of(1, ago=30, failure="harness_missing"),
        _run_of(2, ago=20, agent=one.did),
        _run_of(3, ago=10, agent=two.did),
    ]
    said = await _say(
        world,
        _said(one, "stopped"),
        _said(two, "working"),
        automations=[NIGHTLY],
        runs=runs,
    )
    assert said == []

    nightly = (await _automations(reader))["nightly"]
    assert {
        key: nightly[key] for key in ("team", "on", "when", "owner", "run_count")
    } == {
        "team": TEAM,
        "on": True,
        "when": NIGHTLY["when"],
        "owner": "did:aw:ana",
        "run_count": 3,
    }
    assert nightly["person"] == world.person.stable_id
    assert nightly["machine"] == {"id": world.machine_id, "offline_since": None}
    assert (nightly["last_run"]["id"], nightly["last_run"]["result"]) == (
        _id(3),
        "running",
    )

    read = await _runs(world, reader)
    assert [
        (r["result"], r["failure"], r["agent"] and r["agent"]["did_key"]) for r in read
    ] == [
        ("running", None, two.did),
        ("stopped", None, one.did),
        ("failed", "harness_missing", None),
    ]
    assert read[0]["ended_at"] is None and read[1]["ended_at"] is not None
    assert read[2]["ended_at"] == read[2]["started_at"]

    # The same report again adds nothing. What the agent does goes on in its run,
    # and stays there when the computer has no such agent any more.
    assert await _say(world, automations=[NIGHTLY], runs=runs) == []
    assert (await _automations(reader))["nightly"]["run_count"] == 3
    await _say(world, _said(two, "lost"))
    assert (await _runs(world, reader))[0]["result"] == "lost"
    await _say(world, _said(two, "working"))
    assert (await _runs(world, reader))[0] == read[0]
    await _say(world, whole=True)
    assert [r["result"] for r in await _runs(world, reader)] == [
        "stopped",
        "stopped",
        "failed",
    ]
    # A whole report that says nothing of automations drops none.
    assert (await _automations(reader))["nightly"]["on"] is True


@pytest.mark.asyncio
async def test_a_team_knows_whether_it_is_told_of_automations(world):  # noqa: F811
    reader = await _connect(world)

    async def reported():
        read = await reader.request("GET", "/v1/automations")
        assert read.status_code == 200, read.text
        body = read.json()
        assert body["incomplete"] is False
        return body["reported"], [a["on"] for a in body["automations"]]

    idle, other = _said(reader, "idle"), "crew:nobody.example"
    await _say(world, idle)
    assert await reported() == (None, [])
    await _say(world, automations=[], reported={TEAM: False, other: False})
    assert await reported() == (False, [])
    await _say(world, automations=[NIGHTLY], reported={TEAM: True})
    assert await reported() == (True, [True])
    # Nothing said of it changes nothing.
    await _say(world, idle, whole=True)
    assert await reported() == (True, [True])
    # The line is gone from the file: said to be off, and what the team had stays.
    await _say(world, idle, automations=[], reported={TEAM: False}, whole=True)
    assert await reported() == (False, [False])
    # The computer has no agent in the team any more.
    await _say(world, idle, automations=[], reported={}, whole=True)
    assert await reported() == (None, [False])

    broken = await _report(
        world, change=lambda report: report.update(automations_reported={TEAM: "yes"})
    )
    assert broken.status_code == 422, broken.text


@pytest.mark.asyncio
async def test_a_list_is_incomplete_while_one_computer_does_not_tell(world):  # noqa: F811
    reader = await _connect(world)
    await _say(world, _said(reader, "idle"), automations=[], reported={TEAM: True})
    other = await _another_computer(world)
    theirs = await _connect(other)
    for says, expected in ((False, (True, True)), (True, (True, False))):
        await _say(other, _said(theirs, "idle"), automations=[], reported={TEAM: says})
        read = (await reader.request("GET", "/v1/automations")).json()
        assert (read["reported"], read["incomplete"]) == expected


@pytest.mark.asyncio
async def test_a_permanent_agents_runs_in_one_session(world):  # noqa: F811
    reader = await _connect(world)
    subject = Agent(
        world, world.person_key, world.person.team_certificate, world.person.chain
    )
    run = await _run(world, subject)
    named = await run.request(
        "PUT", "/v1/agents/me/machine", {"machine": world.machine_id}
    )
    assert named.status_code == 200, named.text
    grant = {"grant": run.grant_id}
    desk = {**NIGHTLY, "name": "desk", "when": {"kind": "always"}}
    first = {**_run_of(1, "desk", ago=20, **grant), "cause": {"kind": "always"}}
    second = _run_of(2, ago=10, **grant)
    assert (
        await _say(
            world,
            {**grant, "state": "working"},
            automations=[NIGHTLY, desk],
            runs=[first, second],
        )
        == []
    )
    # It was told its next work in the same session: the run before is over.
    [before], [now] = await _runs(world, reader, "desk"), await _runs(world, reader)
    assert (before["result"], now["result"]) == ("stopped", "running")
    assert before["ended_at"] == now["started_at"]
    assert before["cause"] == {"kind": "always"}
    await _say(world, {**grant, "state": "lost"})
    [before], [now] = await _runs(world, reader, "desk"), await _runs(world, reader)
    assert (before["result"], now["result"]) == ("stopped", "lost")


async def _retire(world, agent):  # noqa: F811
    own = (await agent.request("POST", "/v1/connect", b"{}")).json()["workspace_id"]
    deleted = await agent.request("DELETE", f"/v1/workspaces/{own}")
    assert deleted.status_code == 200, deleted.text


@pytest.mark.asyncio
async def test_an_agent_that_finished_and_retired(world):  # noqa: F811
    reader, early, late, lost, unseen = [await _connect(world) for _ in range(5)]
    await _say(
        world,
        _said(early, "working"),
        _said(lost, "lost"),
        automations=[NIGHTLY],
        runs=[
            _run_of(1, ago=9, agent=early.did),
            _run_of(2, ago=8, agent=lost.did),
            _run_of(3, ago=7, agent=unseen.did),
        ],
    )
    for agent in (early, late, lost):
        await _retire(world, agent)
    # Its state is of no agent here; its run stands, also one told only now.
    said = await _say(
        world, _said(early, "stopped"), runs=[_run_of(4, ago=6, agent=late.did)]
    )
    assert said == [{"agent": early.did, "code": "agent_not_found"}]
    read = {one["id"]: one for one in await _runs(world, reader)}
    assert [
        (read[_id(n)]["result"], read[_id(n)]["agent_retired"]) for n in range(1, 5)
    ] == [("stopped", True), ("lost", True), ("running", False), ("stopped", True)]
    ended = read[_id(1)]["ended_at"]
    assert ended is not None and read[_id(4)]["ended_at"] is not None

    # Said again as a start that failed, a run keeps its agent.
    await _say(world, runs=[_run_of(3, ago=7, failure="other")])
    read = {one["id"]: one for one in await _runs(world, reader)}
    assert read[_id(3)]["result"] == "running" and read[_id(3)]["agent"]

    # The computer says all that it has, without an agent whose state it never
    # said. What ended a run before is not moved.
    await _say(world, whole=True)
    read = {one["id"]: one for one in await _runs(world, reader)}
    assert read[_id(3)]["result"] == "stopped" and read[_id(3)]["ended_at"]
    assert read[_id(1)]["ended_at"] == ended


@pytest.mark.asyncio
async def test_what_one_report_can_ask(world, monkeypatch):  # noqa: F811
    reader = await _connect(world)
    many = [{**NIGHTLY, "team": f"t{n}:x.example"} for n in range(51)]
    for broken in ([NIGHTLY, NIGHTLY], many):
        refused = await _report(
            world, change=lambda report, said=broken: report.update(automations=said)
        )
        assert refused.status_code == 422, refused.text

    # A no is asked for once until the computer is checked again, and only so
    # many teams are.
    others = [f"other{n}:{TEAM.split(':')[1]}" for n in range(3)]
    for team in others:
        await admit_team(
            db=world.env.db, team_id=team, team_did_key="did:key:z6Mkother"
        )
    asked = []

    async def answers(_, *, team_id, did_aw):
        asked.append(team_id)
        return answering_person.AnsweringPerson(
            did_aw, "certificate" if team_id == TEAM else None
        )

    monkeypatch.setattr(agent_states, "resolve_answering_person", answers)
    monkeypatch.setattr(agent_states, "MAX_TEAMS", 2)
    first, second = (
        [{**NIGHTLY, "team": one} for one in pair] for pair in (others[:2], others[1:])
    )
    await _say(world, _said(reader, "idle"))
    said = await _say(world, automations=first)
    assert [one["code"] for one in said] == ["not_a_member"] * 2
    assert asked == others[:2]
    said = await _say(world, automations=second)
    assert [one["code"] for one in said] == ["not_a_member", "team_not_read"]
    assert asked == others[:2]
    monkeypatch.setattr(agent_states, "CHECKED_FOR", timedelta(0))
    await _say(world, automations=second)
    assert asked == others[:2] + others[1:]


@pytest.mark.asyncio
async def test_what_is_not_taken_spoils_nothing_else(world, monkeypatch):  # noqa: F811
    reader = await _connect(world)
    elsewhere = {**NIGHTLY, "team": "crew:nobody.example"}
    said = await _say(
        world,
        _said(reader, "idle"),
        automations=[NIGHTLY, elsewhere],
        runs=[
            _run_of(1, agent=reader.did),
            _run_of(2, agent="did:key:z6Mkstranger"),
            _run_of(3, "unheard-of", failure="other"),
            {**_run_of(4, failure="other"), "team": elsewhere["team"]},
        ],
    )
    assert {json.dumps(one, sort_keys=True) for one in said} == {
        json.dumps(one, sort_keys=True)
        for one in (
            {
                "automation": {"team": elsewhere["team"], "name": "nightly"},
                "code": "not_a_member",
            },
            {"run": _id(2), "code": "agent_not_found"},
            {"run": _id(3), "code": "automation_not_found"},
            {"run": _id(4), "code": "not_a_member"},
        )
    }
    assert [one["id"] for one in await _runs(world, reader)] == [_id(1)]

    # A team whose registry does not answer keeps what it has.
    async def away(*_, **__):
        raise answering_person._unavailable()

    monkeypatch.setattr(agent_states, "resolve_answering_person", away)
    said = await _say(world, automations=[NIGHTLY], runs=[], whole=True)
    assert [one["code"] for one in said] == ["team_not_read"]
    assert (await _automations(reader))["nightly"]["on"] is True


@pytest.mark.asyncio
async def test_words_that_the_service_does_not_know(world):  # noqa: F811
    reader = await _connect(world)
    newer = {**NIGHTLY, "when": {"kind": "moon", "phase": "full"}}
    run = {**_run_of(1, failure="gremlins"), "cause": {"kind": "moon"}}
    assert (
        await _say(world, _said(reader, "idle"), automations=[newer], runs=[run]) == []
    )
    nightly = (await _automations(reader))["nightly"]
    assert nightly["when"] == {"kind": "other"}
    assert (nightly["last_run"]["failure"], nightly["last_run"]["cause"]) == (
        "other",
        {"kind": "other"},
    )
    for broken in (
        {**_run_of(2, failure="other"), "started_at": _at(-2)},
        {**_run_of(2, failure="other"), "agent": reader.did},
        {**_run_of(2, failure="other"), "cause": {"kind": "schedule", "at": "noon"}},
    ):
        refused = await _report(
            world, change=lambda report, run=broken: report.update(runs=[run])
        )
        assert refused.status_code == 422, broken


@pytest.mark.asyncio
async def test_the_last_fifty_runs_are_kept(world, monkeypatch):  # noqa: F811
    monkeypatch.setattr(automation_runs, "RUNS_KEPT", 3)
    reader = await _connect(world)
    runs = [_run_of(n, ago=60 - n, failure="other") for n in range(1, 6)]
    await _say(world, _said(reader, "idle"), automations=[NIGHTLY], runs=runs)
    assert [one["id"] for one in await _runs(world, reader)] == [_id(5), _id(4), _id(3)]
    assert (await _automations(reader))["nightly"]["run_count"] is None


@pytest.mark.asyncio
async def test_an_automation_that_is_off_keeps_its_runs_for_a_time(world):  # noqa: F811
    reader = await _connect(world)
    await _say(
        world,
        _said(reader, "idle"),
        automations=[NIGHTLY],
        runs=[_run_of(1, failure="other")],
    )
    await _say(world, _said(reader, "idle"), automations=[], whole=True)
    assert (await _automations(reader))["nightly"]["on"] is False
    assert len(await _runs(world, reader)) == 1
    db, now = world.env.db, datetime.now(UTC)
    assert await automation_runs.forget_gone(db, now + timedelta(days=89), 10) == 0
    assert await automation_runs.forget_gone(db, now + timedelta(days=91), 10) == 1
    assert await _automations(reader) == {}


@pytest.mark.asyncio
async def test_a_grant_or_a_stranger_reads_no_other_teams_automations(world):  # noqa: F811
    reader = await _connect(world)
    await _say(world, _said(reader, "idle"), automations=[NIGHTLY])
    refused = await world.env.client.get("/v1/automations")
    assert refused.status_code == 401, _code(refused)
