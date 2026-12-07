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

The run's aweb, for every command from the world to the reply, is the
installed pair: the archive and installer of a build receipt
(USER_PATHS_ATTENDED_PAIR), checked against the bundle digest and source
revision the run is given, installed by the pair's own installer in the
client. Before the hold the run also installs the workspace whose soul
composes aweb.messaging from the oats.framework package at that exact source
tree, and the run-owned counterpart. After the release, beside the readback,
the run spawns the seat (aweb.messaging's seat start), sends the counterpart
the seat's first mail, and reads back its reply in the same conversation
(user_paths_attended_seat.py). The verdict names the first stage that
failed, with its command and output.

The stack, its admission and its cleanup are user_paths_stack's own."""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import time
import traceback
from pathlib import Path

import user_paths_stack as stack

IMAGE = os.environ.get("USER_PATHS_ATTENDED_IMAGE")
# The pinned pair: a directory holding a build receipt with its archive and
# installer, and the bundle digest and source revision it must name.
PAIR = os.environ.get("USER_PATHS_ATTENDED_PAIR")
PAIR_BUNDLE = os.environ.get("USER_PATHS_ATTENDED_PAIR_BUNDLE")
PAIR_SOURCE = os.environ.get("USER_PATHS_ATTENDED_PAIR_SOURCE")
RELEASE = stack.EVIDENCE / "release"
# How long the run waits for the attendee before it ends as not attended.
HOLD_SECONDS = int(os.environ.get("USER_PATHS_ATTENDED_HOLD_SECONDS", "2400"))
SCRIPTS = ["world", "steps", "keyring", "readback", "seat"]
# The seat's stages before the hold, and after the release.
BEFORE_HOLD = ["workspace", "counterpart"]
AFTER_RELEASE = ["spawn", "exchange"]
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
    "attended/install.json",
    "attended/workspace.json",
    "attended/counterpart.json",
    "attended/spawn.json",
    "attended/first-mail.envelope",
    "attended/exchange.json",
    "attended/enrollment-result.json",
    "oats/deployment/oats-lock.json",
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
    (
        "the installed pair: the run's archive installed by its own installer at"
        " the bundle digest and source revision the run names; every aweb command"
        " ran its executable",
        [
            ("pair", "aweb_sha256", "executable_sha256"),
            ("pair", "bundle_sha256", "bundle_sha256"),
            ("pair", "source_revision", "source_revision"),
        ],
    ),
    (
        "the seat start completes: the installed aweb.messaging connected the"
        " machine-issued seat to the customer's team at its service and"
        " registered its delivery as session, by external-session",
        [
            ("seat_connect", "status", "=connected"),
            ("seat_connect", "team_id", "team_id"),
            ("seat_wake", "registered", "=true"),
            ("seat_wake", "team_id", "team_id"),
            ("seat_wake", "delivery", "=session"),
            ("seat_wake", "runtime_delivery", "=external-session"),
        ],
    ),
    (
        "the seat's own chain, verified by aweb who, names the person",
        [
            ("seat_who", "human_id", "person"),
            ("seat_who", "identity_valid", "=true"),
        ],
    ),
    (
        "the counterpart, a member of the customer's team, read the seat's first"
        " mail with its signature verified from the seat's key",
        [
            ("first_mail", "verification_status", "=verified"),
            ("first_mail", "from_did", "seat_did"),
        ],
    ),
    (
        "the service attests the first mail's sender as an active member of the"
        " selected team",
        [
            ("first_mail", "membership_team_id", "team_id"),
            ("first_mail", "membership_state", "=active"),
        ],
    ),
    (
        "the counterpart's own verify of the first mail's envelope authenticates"
        " the seat as its sender and names the run's person as the sender's"
        " nearest responsible human",
        [
            ("first_mail_person", "id", "seat_did"),
            ("first_mail_person", "outcome", "=nearest_human"),
            ("first_mail_person", "human_id", "person"),
            ("first_mail_person", "identity_valid", "=true"),
        ],
    ),
    (
        "the counterpart's reply reached the seat in the same conversation, verified",
        [
            ("reply", "conversation_id", "conversation_id"),
            ("reply", "read_verified", "=true"),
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
    if verdict.get("first_failure"):
        failure = verdict["first_failure"]
        summary += f"; first failure: {failure['stage']}"
        if failure.get("command"):
            summary += f" ({failure['command']}, exit {failure.get('exit')})"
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


def conclude(outcome, keeps, readback, cleanup_errors=(), failure=None):
    """The run's verdict from the hold's outcome, the person steps' kept
    public ids, the readback, the first phase that failed and the owned
    cleanup's failures. Only a hold no one released is NOT ATTENDED; a run
    that never reached its hold's release credits nothing and fails. A run
    whose cleanup failed does not pass; the rows its readback matched stay
    recorded. -> the recorded verdict."""
    if outcome == "not attended":
        verdict = dict(status="NOT ATTENDED", outcome=outcome, credited=[])
    elif outcome != "released":
        verdict = dict(status="FAILED", outcome=outcome, credited=[])
    else:
        credited = [name for name, checks in ROWS if matches(readback, keeps, checks)]
        verdict = dict(
            status="PASSED" if len(credited) == len(ROWS) else "FAILED",
            outcome=outcome,
            credited=credited,
        )
    if failure:
        verdict.update(status="FAILED", first_failure=failure)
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
    every step, and the installed pair's aweb, which the person-step driver
    loads the lane with."""
    return (
        f"docker compose -p {stack.PROJECT} -f {stack.COMPOSE} exec"
        f" -e AWEB_BIN={installed_aweb()} cli dbus-run-session -- bash --login"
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


def pair_receipt():
    """The pair's build receipt, refused unless it names the bundle digest
    and source revision the run is given and its archive and installer are
    the bytes it names. -> the receipt."""
    if not (PAIR and PAIR_BUNDLE and PAIR_SOURCE):
        raise RuntimeError(
            "infrastructure: USER_PATHS_ATTENDED_PAIR, USER_PATHS_ATTENDED_PAIR_BUNDLE"
            " and USER_PATHS_ATTENDED_PAIR_SOURCE name the pinned pair"
        )
    receipt = json.loads((Path(PAIR) / "build-receipt.json").read_text())
    framework = receipt["framework"]
    if (framework["bundle_sha256"], framework["source_revision"]) != (
        PAIR_BUNDLE,
        PAIR_SOURCE,
    ):
        raise RuntimeError(
            f"the pair's receipt names bundle {framework['bundle_sha256']} at"
            f" {framework['source_revision']}, not {PAIR_BUNDLE} at {PAIR_SOURCE}"
        )
    for name, digest in (
        (receipt["archive"], receipt["archive_sha256"]),
        (receipt["installer"], receipt["installer_sha256"]),
    ):
        actual = hashlib.sha256((Path(PAIR) / name).read_bytes()).hexdigest()
        if actual != digest:
            raise RuntimeError(f"the pair's {name} is {actual}, not {digest}")
    return receipt


def installed_aweb():
    """The installed pair's aweb in the client, where the seat's install
    stage puts it."""
    return f"/work/pair-installed/{pair_receipt()['version']}/aweb"


def git(*args, cwd):
    """Git in cwd as the run. No automatic maintenance: a commit would
    otherwise start a detached maintenance run that outlives the command and
    races the run's own cleanup of the repository."""
    return stack.run(
        "git",
        "-c",
        "user.name=attended run",
        "-c",
        "user.email=attended-run@example.invalid",
        "-c",
        "maintenance.auto=false",
        "-C",
        str(cwd),
        *args,
        capture=True,
    ).stdout.strip()


def prepare_pair():
    """The pair's receipt, archive and installer in the client's inputs, and
    the oats.framework package at the pair's source: a repository whose
    oats-package is that revision's framework/oats-package tree, object for
    object."""
    receipt = pair_receipt()
    pair = stack.WORK / "pair"
    pair.mkdir()
    for name in ("build-receipt.json", receipt["archive"], receipt["installer"]):
        shutil.copy2(Path(PAIR) / name, pair / name)
    shutil.copy2(Path(PAIR) / "build-receipt.json", stack.EVIDENCE / "attended")
    package = stack.WORK / "oats/package"
    package.mkdir(parents=True)
    archive = subprocess.run(
        [
            "git",
            "-C",
            str(stack.REPO),
            "archive",
            PAIR_SOURCE,
            "framework/oats-package",
        ],
        capture_output=True,
        check=True,
    ).stdout
    subprocess.run(
        ["tar", "-x", "-C", str(package), "--strip-components=1"],
        input=archive,
        check=True,
    )
    git("init", "-q", cwd=package)
    git("add", "-A", cwd=package)
    git("commit", "-qm", f"oats.framework at {PAIR_SOURCE}", cwd=package)
    source_tree = git(
        "rev-parse", f"{PAIR_SOURCE}:framework/oats-package", cwd=stack.REPO
    )
    package_tree = git("rev-parse", "HEAD:oats-package", cwd=package)
    if package_tree != source_tree:
        raise RuntimeError(
            f"the package tree is {package_tree}, not {PAIR_SOURCE}'s {source_tree}"
        )
    return dict(commit=git("rev-parse", "HEAD", cwd=package), tree=package_tree)


def write_workspace(package):
    """The workspace host the deployment names, from the world the harness
    made: team crew, the customer's team, as the default, and one soul,
    seat, whose aweb.messaging comes from the oats.framework package."""
    inputs = json.loads((stack.WORK / "attended-world.json").read_text())["inputs"]
    host = stack.WORK / "oats/host"
    (host / "souls/seat").mkdir(parents=True)
    reference = "file:///work/oats/host"
    (host / "oats-workspace.yaml").write_text(
        "schemaVersion: 2\n"
        "name: attended\n"
        f"members:\n  - {reference}\n"
        f"packages:\n  oats.framework: git:file:///work/oats/package@{package['commit']}\n"
        f'teams:\n  crew: {{ team: "{inputs["team_id"]}", description: the customer\'s team }}\n'
        "defaultTeam: crew\n"
    )
    (host / "oats-membership.yaml").write_text(
        f"schemaVersion: 2\nworkspace: {reference}\n"
    )
    (host / "souls/seat/soul.yaml").write_text(
        "schemaVersion: 2\nname: seat\ndescription: The attended run's seat\n"
        "work: directory\nknowledge: none\n"
        "capabilities:\n  aweb.messaging: { from: package }\n"
    )
    (host / "souls/seat/AGENTS.md").write_text("# Seat\n\nThe attended run's seat.\n")
    git("init", "-q", cwd=host)
    git("add", "-A", cwd=host)
    git("commit", "-qm", "the attended run's workspace", cwd=host)
    shutil.copytree(
        host,
        stack.EVIDENCE / "attended/workspace-host",
        ignore=shutil.ignore_patterns(".git"),
    )


def printed(output):
    if isinstance(output, bytes):
        return output.decode(errors="replace")
    return output or ""


def failure_of(phase, error):
    """The record of what ended phase: the command, how it ended (exited or
    timeout), its exit and its output, or the error raised. -> the record."""
    if isinstance(error, subprocess.CalledProcessError):
        return dict(
            stage=phase,
            command=" ".join(str(part) for part in error.cmd),
            outcome="exited",
            exit=error.returncode,
            stdout=printed(error.stdout),
            stderr=printed(error.stderr),
        )
    if isinstance(error, subprocess.TimeoutExpired):
        return dict(
            stage=phase,
            command=" ".join(str(part) for part in error.cmd),
            outcome="timeout",
            exit=None,
            timeout=error.timeout,
            stdout=printed(error.stdout),
            stderr=printed(error.stderr),
        )
    return dict(stage=phase, error="".join(traceback.format_exception(error)))


def seat_stage(stage, timeout):
    """One stage of user_paths_attended_seat.py in the client. It passes only
    when its process exits 0 and its answer says ok. -> (the answer the run
    goes on with, the failure or None). A stage whose process failed
    credits nothing, whatever its answer says; that answer stays on disk as
    the stage wrote it."""
    ended = None
    try:
        in_client(
            stage,
            "env",
            "AWEB_BIN=" + installed_aweb(),
            "python3",
            "/work/user_paths_attended_seat.py",
            stage,
            timeout=timeout,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        ended = failure_of(stage, error)
    answer = stack.WORK / f"attended/{stage}.json"
    record = json.loads(answer.read_text()) if answer.exists() else None
    if record is not None and not record.get("ok"):
        failure = dict(stage=stage, **record["failed"])
    elif ended is not None:
        failure = ended
    elif record is None:
        failure = dict(stage=stage, error="the stage wrote no answer")
    else:
        return record, None
    return dict(stage=stage, ok=False, failed=failure), failure


def seat_readback(stages, keeps):
    """The seat's stages as rows read: the values each credited row compares,
    and the keeps they are compared with. -> (readback, keeps)."""
    readback, keeps = {}, dict(keeps)
    receipt = pair_receipt()
    keeps.update(
        executable_sha256=receipt["executable_sha256"],
        bundle_sha256=PAIR_BUNDLE,
        source_revision=PAIR_SOURCE,
    )
    install = stages.get("install") or {}
    if install.get("ok"):
        readback["pair"] = install["answer"]
    spawn = stages.get("spawn") or {}
    if spawn.get("ok"):
        files = spawn["answer"]["files"]
        connect = files.get("09-result.json") or {}
        wake = files.get("10-result.json") or {}
        readback["seat_connect"] = dict(
            status=connect.get("status"), team_id=connect.get("team_id")
        )
        readback["seat_wake"] = dict(
            registered=str(
                wake.get("status") in ("registered", "already_registered")
            ).lower(),
            team_id=wake.get("team_id"),
            delivery=wake.get("delivery"),
            runtime_delivery=wake.get("runtime_delivery"),
        )
        keeps["seat_did"] = spawn["answer"]["seat_did"]
    exchange = stages.get("exchange") or {}
    if exchange.get("ok"):
        answer = exchange["answer"]
        who = answer["who"]
        readback["seat_who"] = dict(
            human_id=who.get("human_id"),
            identity_valid=str(who.get("identity_valid")).lower(),
        )
        received = answer["received"]
        membership = received.get("sender_membership") or {}
        readback["first_mail"] = dict(
            verification_status=received.get("verification_status"),
            from_did=received.get("from_did"),
            membership_team_id=membership.get("team_id"),
            membership_state=membership.get("state"),
        )
        verified = answer["verified"]
        readback["first_mail_person"] = dict(
            id=verified.get("id"),
            outcome=verified.get("outcome"),
            human_id=verified.get("human_id"),
            identity_valid=str(verified.get("identity_valid")).lower(),
        )
        # The exchange stage's exact read of the reply passed.
        readback["reply"] = dict(
            conversation_id=answer["reply"]["conversation_id"], read_verified="true"
        )
        keeps["conversation_id"] = answer["sent"]["conversation_id"]
    return readback, keeps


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


def run_stages(package, run):
    """The run from the stack's start to its last stage, recording into run:
    the hold's outcome, the person steps' keeps, the readback, each seat
    stage's answer and the first failure. The first phase that fails, by
    its command's exit, a timeout or an error, ends the run there."""
    stages = run["stages"]

    def step(name, action):
        with stack.phase(name):
            try:
                action()
            except Exception as error:
                run["failure"] = failure_of(name, error)
        return "failure" not in run

    def staged(name, timeout):
        def seat():
            stages[name], failure = seat_stage(name, timeout)
            if failure:
                run["failure"] = failure

        return step(name, seat)

    def world():
        in_client(
            "world",
            "env",
            "AWEB_BIN=" + installed_aweb(),
            "python3",
            "/work/user_paths_attended_world.py",
            "/work/attended-world.json",
            timeout=180,
        )

    def held():
        run["outcome"] = hold(HOLD_SECONDS)

    def readback():
        in_client(
            "readback",
            "env",
            "AWEB_BIN=" + installed_aweb(),
            "python3",
            "/work/user_paths_attended_readback.py",
            "/work/attended/readback.json",
            timeout=120,
        )
        read = json.loads((stack.WORK / "attended/readback.json").read_text())
        run["keeps"], run["readback"] = read["keeps"], read["readback"]

    if not step("setup", stack.start_stack):
        return
    # Every aweb command from here on is the installed pair's.
    if not staged("install", 180):
        return
    if not step("world", world):
        return
    if not step("workspace-host", lambda: write_workspace(package)):
        return
    for name in BEFORE_HOLD:
        if not staged(name, 300):
            return
    if not step("sheet", sheet) or not step("hold", held):
        return
    if run["outcome"] != "released":
        return
    if not step("readback", readback):
        return
    for name in AFTER_RELEASE:
        if not staged(name, 360):
            return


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
    package = prepare_pair()
    source_sha = stack.run("git", "rev-parse", "HEAD", capture=True).stdout.strip()
    (stack.EVIDENCE / "source-sha.txt").write_text(source_sha + "\n")
    (stack.EVIDENCE / "source-status.txt").write_text(
        stack.run("git", "status", "--porcelain", capture=True).stdout
    )
    stack.COMPOSE.write_text(json.dumps(stack.configuration()))
    run = dict(outcome="not concluded", keeps={}, readback={}, stages={})
    try:
        run_stages(package, run)
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_errors = stack.owned_cleanup([("attended outputs", keep_outputs)])
        stack.TIMINGS["total"] = round(time.monotonic() - stack.START, 3)
        (stack.EVIDENCE / "timings.json").write_text(
            json.dumps(stack.TIMINGS, indent=2) + "\n"
        )
        seat_read, keeps = seat_readback(run["stages"], run["keeps"])
        verdict = conclude(
            run["outcome"],
            keeps,
            {**run["readback"], **seat_read},
            cleanup_errors,
            run.get("failure"),
        )
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))
    assert verdict["status"] == "PASSED", verdict


if __name__ == "__main__":
    main()
