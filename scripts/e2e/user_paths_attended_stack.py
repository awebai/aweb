#!/usr/bin/env python3
"""The attended customer-stack run: one disposable user-path stack whose
client runs USER_PATHS_ATTENDED_IMAGE, the customer's namespace, team and
machine prepared by the harness, then a hold while a person at the client
container's terminal runs the native person steps
(user_paths_aweb.PERSON_STEPS). The run owner releases the hold with the
RELEASE marker; the run then reads back what the registry, the server and
the native preflight hold, credits each row only when it names this run's
own identities, and cleans up. A hold no one releases ends as not attended,
with the same owned cleanup.

The stack, its admission and its cleanup are user_paths_stack's own."""

import json
import os
import shutil
import time

import user_paths_stack as stack

IMAGE = os.environ.get("USER_PATHS_ATTENDED_IMAGE")
RELEASE = stack.EVIDENCE / "release"
# What this run writes in its evidence directory; begin() removes what an
# earlier invocation left, so none of it is credited to this one.
STAGE_OUTPUTS = [
    "attended",
    "harness",
    "release",
    "source-sha.txt",
    "source-status.txt",
    "timings.json",
    "local-images.json",
    "infrastructure.json",
    "services.log",
]
# Each credited row: its name, then how its readback must name this run's
# keeps. A row is credited only when every pair matches and is non-empty.
ROWS = [
    (
        "the person is a verified human member of the customer's team at its server",
        [
            ("server_person", "did_aw", "person"),
            ("server_person", "certificate_id", "certificate_id"),
            ("server_person", "verified_human", "=true"),
        ],
    ),
    (
        "the person issued the machine: its registered chain names the person as"
        " its immediate parent (native preflight's read)",
        [
            ("preflight_machine", "id", "machine"),
            ("preflight_machine", "immediate_parent", "person"),
        ],
    ),
    (
        "native before_create preflight on an attended person's machine;"
        " expected-binding file supplied by the harness: the person's current"
        " membership at its exact digest and the team's signed server record",
        [
            ("preflight_membership", "team_id", "team_id"),
            ("preflight_membership", "certificate_id", "certificate_id"),
            ("preflight_membership", "verified", "=true"),
            ("preflight_team", "id", "team_id"),
            ("preflight_team", "verified", "=true"),
        ],
    ),
]


def write_verdict(verdict):
    (stack.EVIDENCE / "attended/verdict.json").write_text(
        json.dumps(verdict, indent=2) + "\n"
    )
    summary = f"user-paths-attended {verdict['status']}; credited {len(verdict['credited'])}/{len(ROWS)}"
    if verdict["credited"]:
        summary += ": " + "; ".join(verdict["credited"])
    (stack.EVIDENCE / "attended/summary.txt").write_text(summary + "\n")
    print(summary, flush=True)


def begin():
    """This invocation's evidence before any prerequisite: an earlier run's
    outputs are removed and the verdict stands FAILED until the run
    concludes."""
    for name in STAGE_OUTPUTS:
        path = stack.EVIDENCE / name
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    (stack.EVIDENCE / "attended").mkdir()
    write_verdict(dict(status="FAILED", outcome="not concluded", credited=[]))


def hold(timeout, poll=2.0):
    """Waits for the run owner's RELEASE marker. -> "released", or
    "not attended" once timeout seconds pass without it."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if RELEASE.exists():
            return "released"
        time.sleep(poll)
    return "released" if RELEASE.exists() else "not attended"


def matches(readback, keeps, checks):
    for source, field, expected in checks:
        found = (readback.get(source) or {}).get(field)
        want = expected[1:] if expected.startswith("=") else keeps.get(expected)
        if not found or not want or found != want:
            return False
    return True


def conclude(outcome, keeps, readback):
    """The run's verdict from the hold's outcome, the person steps' kept
    public ids and the readback. -> the recorded verdict."""
    if outcome != "released":
        verdict = dict(status="NOT ATTENDED", outcome=outcome, credited=[])
    else:
        credited = [name for name, checks in ROWS if matches(readback, keeps, checks)]
        verdict = dict(
            status="PASSED" if len(credited) == len(ROWS) else "FAILED",
            outcome=outcome,
            credited=credited,
        )
    write_verdict(verdict)
    return verdict
