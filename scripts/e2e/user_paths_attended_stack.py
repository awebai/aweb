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
import signal
import subprocess
import time
from pathlib import Path

import user_paths_stack as stack

IMAGE = os.environ.get("USER_PATHS_ATTENDED_IMAGE")
RELEASE = stack.EVIDENCE / "release"
# How long the run waits for the attendee before it ends as not attended.
HOLD_SECONDS = int(os.environ.get("USER_PATHS_ATTENDED_HOLD_SECONDS", "2400"))
SCRIPTS = ["world", "steps", "keyring", "readback"]
# What the run keeps from the client container: public ids, exits, the
# attendee's reported prompt counts and the native preflight's answer.
KEPT = [
    "attended-world.json",
    "attended/state.json",
    "attended/keyring.txt",
    "attended/readback.json",
    "attended/expected-binding.json",
    "attended/preflight.json",
    "attended/preflight-exit.txt",
]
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
    if verdict.get("cleanup_errors"):
        summary += "; cleanup failed: " + "; ".join(verdict["cleanup_errors"])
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


def conclude(outcome, keeps, readback, cleanup_errors=()):
    """The run's verdict from the hold's outcome, the person steps' kept
    public ids, the readback and the owned cleanup's failures. A run whose
    cleanup failed does not pass; the rows its readback matched stay
    recorded. -> the recorded verdict."""
    if outcome != "released":
        verdict = dict(status="NOT ATTENDED", outcome=outcome, credited=[])
    else:
        credited = [name for name, checks in ROWS if matches(readback, keeps, checks)]
        verdict = dict(
            status="PASSED" if len(credited) == len(ROWS) else "FAILED",
            outcome=outcome,
            credited=credited,
        )
    if cleanup_errors:
        verdict.update(status="FAILED", cleanup_errors=list(cleanup_errors))
    write_verdict(verdict)
    return verdict


def in_client(name, *argv, timeout):
    """argv run in the client container as the lane's user; its output kept
    as evidence under name. -> its stdout."""
    try:
        done = stack.compose("exec", "-T", "cli", *argv, capture=True, timeout=timeout)
    except subprocess.CalledProcessError as failed:
        (stack.EVIDENCE / f"attended/{name}.stderr.txt").write_text(failed.stderr or "")
        raise
    (stack.EVIDENCE / f"attended/{name}.stderr.txt").write_text(done.stderr)
    return done.stdout


def attach_command():
    """The attendee's terminal in the client container: one session bus for
    every step, and the run's aweb binary, which the person-step driver
    loads the lane with."""
    return (
        f"docker compose -p {stack.PROJECT} -f {stack.COMPOSE} exec"
        f" -e AWEB_BIN={stack.AWEB_BINARY} cli dbus-run-session -- bash --login"
    )


def sheet():
    """The attendee's commands, in the order they type them."""
    attach = attach_command()
    lines = [
        "Attended run: the person's steps at the client container's terminal.",
        "",
        "1. Open a terminal on this host and attach to the client container:",
        f"   {attach}",
        "2. Start this session's keyring (type a throwaway password twice):",
        "   python3 /work/user_paths_attended_keyring.py",
        "3. Run each person step in turn, reading what each says first:",
        "   python3 /work/user_paths_attended_steps.py next",
        "   A refused step stays next; tell the run owner before going on.",
        "4. When the last step is done, the run owner releases the hold:",
        f"   touch {RELEASE}",
        "",
        f"The hold ends as not attended after {HOLD_SECONDS} seconds without a release.",
    ]
    text = "\n".join(lines) + "\n"
    (stack.EVIDENCE / "attended/sheet.txt").write_text(text)
    print(text, flush=True)


def prepare_inputs():
    """The attended scripts beside the lane's own inputs, readable by the
    lane's user in the client container."""
    stack.prepare_container_inputs()
    for name in SCRIPTS:
        shutil.copy2(
            stack.REPO / f"scripts/e2e/user_paths_attended_{name}.py",
            stack.WORK / f"user_paths_attended_{name}.py",
        )
        shutil.copy2(
            stack.REPO / f"scripts/e2e/user_paths_attended_{name}.py",
            stack.EVIDENCE / "harness",
        )


def keep_outputs():
    for relative in KEPT:
        source = stack.WORK / relative
        if source.exists():
            shutil.copy2(source, stack.EVIDENCE / "attended" / Path(relative).name)


def main():
    begin()

    # A gate timeout/interrupt must reach the same owned cleanup as a failure.
    def interrupted(signum, _frame):
        raise InterruptedError(f"user-paths-attended interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    stack.admit_local_images(
        IMAGE,
        "infrastructure: USER_PATHS_ATTENDED_IMAGE is missing; build it with make user-paths-attended-image",
    )
    prepare_inputs()
    source_sha = stack.run("git", "rev-parse", "HEAD", capture=True).stdout.strip()
    (stack.EVIDENCE / "source-sha.txt").write_text(source_sha + "\n")
    (stack.EVIDENCE / "source-status.txt").write_text(
        stack.run("git", "status", "--porcelain", capture=True).stdout
    )
    stack.COMPOSE.write_text(json.dumps(stack.configuration()))
    outcome, keeps, readback = "not concluded", {}, {}
    try:
        with stack.phase("setup"):
            stack.start_stack()
        with stack.phase("world"):
            in_client(
                "world",
                "env",
                "AWEB_BIN=" + stack.AWEB_BINARY,
                "python3",
                "/work/user_paths_attended_world.py",
                "/work/attended-world.json",
                timeout=180,
            )
        sheet()
        with stack.phase("hold"):
            outcome = hold(HOLD_SECONDS)
        if outcome == "released":
            with stack.phase("readback"):
                in_client(
                    "readback",
                    "env",
                    "AWEB_BIN=" + stack.AWEB_BINARY,
                    "python3",
                    "/work/user_paths_attended_readback.py",
                    "/work/attended/readback.json",
                    timeout=120,
                )
                read = json.loads((stack.WORK / "attended/readback.json").read_text())
                keeps, readback = read["keeps"], read["readback"]
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_errors = stack.owned_cleanup([("attended outputs", keep_outputs)])
        stack.TIMINGS["total"] = round(time.monotonic() - stack.START, 3)
        (stack.EVIDENCE / "timings.json").write_text(
            json.dumps(stack.TIMINGS, indent=2) + "\n"
        )
        verdict = conclude(outcome, keeps, readback, cleanup_errors)
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))
    assert verdict["status"] == "PASSED", verdict


if __name__ == "__main__":
    main()
