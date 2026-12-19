#!/usr/bin/env python3
"""Own one disposable user-path stack for the Hermes stage: the standing
Hermes plugin's live probes, against one real Hermes gateway on the seat H2,
in the stack's client container; retain phase timings and evidence.

The stack is user_paths_stack.py's own: the same services, admission, start
and owned cleanup. Its client container runs USER_PATHS_HERMES_IMAGE, built
from the tree-labelled runtime image by `make user-paths-hermes-image`; this
run pulls, fetches and installs nothing. The actors are made in that
container through the built aweb (user_paths_hermes_world.py), outcomes are
read from the stack's store with user_paths_aweb.server_row, and every case
runs in a fresh process and Hermes home.

The registry-outage case runs last: the run owner stops the stack's
registry, so no case may follow it. The server keeps a receiver's verified
identity binding for _BINDING_TTL seconds (server/src/aweb/identity_binding.py),
and only within that window does the receiver's own read survive the outage;
the case starts its gateway within BINDING_WINDOW of the receiver's last use
(the cases' last gateway), or fails.
"""

import json
import os
import shutil
import signal
import subprocess
import time

import user_paths_stack as stack

IMAGE = os.environ.get("USER_PATHS_HERMES_IMAGE")
HERMES_SOURCE_SHA = os.environ.get("HERMES_SOURCE_SHA")
PACKAGE = "hermes-aweb-platform-standing"
TESTS = f"/work/{PACKAGE}/tests"
# The stage's cases in their order, each with its own time bound in seconds.
CASES = [
    ("chat", "test_live_chat.LiveChatTests.test_unread_burst_and_stream_restart", 150),
    ("mail_routes", "test_live_delivery.LiveDeliveryTests.test_mail_reply_routes", 120),
    (
        "mail_failed",
        "test_live_delivery.LiveDeliveryTests.test_failed_mail_stays_unread_until_explicit_recovery",
        120,
    ),
    ("team", "test_live_delivery.LiveDeliveryTests.test_strict_team_intake", 270),
    (
        "unauthorized",
        "test_live_delivery.LiveDeliveryTests.test_a_verified_unlisted_sender_is_refused_by_hermes",
        120,
    ),
    (
        "clarify",
        "test_live_delivery.LiveDeliveryTests.test_clarify_refusal_and_ordered_content",
        120,
    ),
    (
        "approval",
        "test_live_delivery.LiveDeliveryTests.test_aweb_cannot_resolve_approval_or_receive_prompt",
        120,
    ),
    (
        "stop",
        "test_live_delivery.LiveDeliveryTests.test_stop_is_content_and_shutdown_leaves_mail_unread",
        120,
    ),
    (
        "home_notice",
        "test_live_delivery.LiveDeliveryTests.test_first_contact_notice_stays_local",
        120,
    ),
    ("health", "test_live_delivery.LiveDeliveryTests.test_stream_health", 120),
]
BUDGET = 1500
# Below the server's 60 s identity-binding cache, with margin for the gateway.
BINDING_WINDOW = 40
PROBE_ENV = [
    "AWEB_BIN=" + stack.AWEB_BINARY,
    "HERMES_AGENT_SOURCE=/opt/hermes",
    "HERMES_LIVE_WORLD=/work/hermes-world.json",
    f"HERMES_LIVE_PLUGIN_SOURCE=/work/{PACKAGE}",
]
PYTHON = "/opt/hermes/.venv/bin/python"
OUTCOMES = []
# What this stage writes in its evidence directory; begin() removes what an
# earlier invocation left, so none of it is credited to this one.
STAGE_OUTPUTS = [
    "hermes",
    "harness",
    "source-sha.txt",
    "source-status.txt",
    "timings.json",
    "local-images.json",
    "infrastructure.json",
    "services.log",
]


def text_of(stream):
    """A captured stream as text: a timed-out run's partial output is bytes."""
    if stream is None:
        return ""
    if isinstance(stream, bytes):
        return stream.decode(errors="replace")
    return stream


def in_client(name, argv, timeout, workdir=None):
    """argv run in the client container as the lane's user; its output kept
    as evidence under name. -> the completed process."""
    command = ["docker", "compose", "-p", stack.PROJECT, "-f", str(stack.COMPOSE)]
    command += ["exec", "-T"]
    for setting in PROBE_ENV:
        command += ["-e", setting]
    if workdir:
        command += ["-w", workdir]
    started = time.monotonic()
    try:
        result = subprocess.run(
            [*command, "cli", *argv],
            text=True,
            capture_output=True,
            timeout=timeout,
            cwd=stack.REPO,
        )
    except subprocess.TimeoutExpired as expired:
        result = subprocess.CompletedProcess(
            argv, 124, text_of(expired.stdout), text_of(expired.stderr) + "\ntimed out"
        )
    seconds = round(time.monotonic() - started, 3)
    out = stack.EVIDENCE / "hermes" / name
    out.mkdir(parents=True, exist_ok=True)
    (out / "stdout.txt").write_text(result.stdout or "")
    (out / "stderr.txt").write_text(result.stderr or "")
    (out / "exit.txt").write_text(f"{result.returncode} {seconds}s\n")
    return result


def receipts(result):
    """The JSON receipts a probe printed."""
    found = []
    for line in ((result.stdout or "") + "\n" + (result.stderr or "")).splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and ("case" in value or "upstream_hermes" in value):
            found.append(value)
    return found


def record(name, status, result, **more):
    OUTCOMES.append(
        dict(
            case=name,
            status=status,
            exit=result.returncode,
            receipts=receipts(result),
            **more,
        )
    )
    (stack.EVIDENCE / "hermes/results.json").write_text(
        json.dumps(dict(outcomes=OUTCOMES), indent=2, default=str) + "\n"
    )


def prepare_inputs():
    """The world script and the plugin package beside the lane's own inputs,
    readable by the lane's user in the client container."""
    stack.prepare_container_inputs()
    shutil.copy2(
        stack.REPO / "scripts/e2e/user_paths_hermes_world.py",
        stack.WORK / "user_paths_hermes_world.py",
    )
    shutil.copytree(
        stack.REPO / "packages" / PACKAGE,
        stack.WORK / PACKAGE,
        ignore=shutil.ignore_patterns("__pycache__"),
    )


def provenance():
    """What the client container runs: Hermes's source and lock, the
    interpreter and its download record, and the aweb build."""
    script = (
        "set -e; git -C /opt/hermes rev-parse HEAD; sha256sum /opt/hermes/uv.lock; "
        "/opt/hermes/.venv/bin/python -c 'import platform; print(platform.python_version())'; "
        "uv python list --only-downloads --output-format json "
        "\"cpython-$(/opt/hermes/.venv/bin/python -c 'import platform; print(platform.python_version())')\"; "
        "sha256sum /opt/uv/uv; uv --version; "
        f"{stack.AWEB_BINARY} version"
    )
    result = in_client("provenance", ["sh", "-c", script], 60)
    if result.returncode != 0:
        raise RuntimeError("provenance read failed: " + result.stderr[-2000:])
    head = result.stdout.splitlines()[0].strip()
    if head != HERMES_SOURCE_SHA:
        raise RuntimeError(f"Hermes is at {head}, not {HERMES_SOURCE_SHA}")


def registry_outage(receiver_last_used):
    """The unverified-sender case: the addressless sender's mail is queued
    while the registry is up and no gateway runs, the run owner stops the
    registry, and a gateway then starts on H2 within BINDING_WINDOW of the
    receiver's last use (receiver_last_used, a monotonic time)."""
    queued = in_client(
        "unverified_send",
        [PYTHON, f"{TESTS}/live_delivery_probe.py", "unverified_send"],
        90,
    )
    if queued.returncode != 0:
        record("registry-outage", "FAILED", queued, step="queue")
        return
    stopped = subprocess.run(
        ["docker", "compose", "-p", stack.PROJECT, "-f", str(stack.COMPOSE)]
        + ["stop", "awid"],
        text=True,
        capture_output=True,
        timeout=60,
        cwd=stack.REPO,
    )
    after = stack.compose(
        "ps", "--all", "--format", "{{.Service}} {{.State}}", capture=True, timeout=15
    ).stdout
    window = round(time.monotonic() - receiver_last_used, 3)
    if window > BINDING_WINDOW:
        record(
            "registry-outage",
            "FAILED",
            stopped,
            step=f"the gateway would start {window}s after the receiver's last use",
        )
        return
    observed = in_client(
        "unverified",
        [PYTHON, f"{TESTS}/live_delivery_probe.py", "unverified"],
        120,
    )
    text = (observed.stdout or "") + (observed.stderr or "")
    delivered = any(r.get("case") == "unverified" for r in receipts(observed))
    record(
        "registry-outage",
        "PASSED"
        if stopped.returncode == 0 and observed.returncode == 0 and delivered
        else "FAILED",
        observed,
        window_seconds=window,
        queued=receipts(queued),
        registry_stop=dict(exit=stopped.returncode, stderr=stopped.stderr[-2000:]),
        after_state=after.split("\n"),
        receiver_refused="identity_binding_unavailable" in text,
    )


def begin():
    """This invocation's evidence before any prerequisite: an earlier run's
    outputs are removed and the verdict stands FAILED until the run concludes,
    so a run that stops early never leaves an older verdict in place."""
    for name in STAGE_OUTPUTS:
        path = stack.EVIDENCE / name
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    (stack.EVIDENCE / "hermes").mkdir()
    (stack.EVIDENCE / "hermes/results.json").write_text(
        json.dumps(dict(outcomes=[]), indent=2) + "\n"
    )
    summary = "user-paths-hermes FAILED; not concluded"
    (stack.EVIDENCE / "hermes/summary.txt").write_text(summary + "\n")
    print(summary, flush=True)


def main():
    status = 1
    begin()

    # A gate timeout/interrupt must reach the same owned cleanup as a failure.
    def interrupted(signum, _frame):
        raise InterruptedError(f"user-paths-hermes interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    if not HERMES_SOURCE_SHA:
        raise RuntimeError("infrastructure: HERMES_SOURCE_SHA is required")
    stack.admit_local_images(
        IMAGE,
        "infrastructure: USER_PATHS_HERMES_IMAGE is missing; build it with make user-paths-hermes-image",
    )
    prepare_inputs()
    source_sha = stack.run("git", "rev-parse", "HEAD", capture=True).stdout.strip()
    (stack.EVIDENCE / "source-sha.txt").write_text(source_sha + "\n")
    (stack.EVIDENCE / "source-status.txt").write_text(
        stack.run("git", "status", "--porcelain", capture=True).stdout
    )
    stack.COMPOSE.write_text(json.dumps(stack.configuration()))
    try:
        with stack.phase("setup"):
            stack.start_stack()
        with stack.phase("world"):
            made = in_client(
                "world",
                [
                    "python3",
                    "/work/user_paths_hermes_world.py",
                    "/work/hermes-world.json",
                ],
                180,
            )
            if made.returncode != 0:
                raise RuntimeError("world provisioning failed: " + made.stderr[-4000:])
            # Homes, aliases, team ids and addresses only; no key material.
            shutil.copy2(
                stack.WORK / "hermes-world.json", stack.EVIDENCE / "hermes/world.json"
            )
        with stack.phase("provenance"):
            provenance()
        with stack.phase("cases"):
            for name, test, timeout in CASES:
                result = in_client(
                    name,
                    ["timeout", str(timeout), PYTHON, "-m", "unittest", "-v", test],
                    timeout + 30,
                    workdir=TESTS,
                )
                record(name, "PASSED" if result.returncode == 0 else "FAILED", result)
        with stack.phase("registry-outage"):
            registry_outage(time.monotonic())
        if all(o["status"] == "PASSED" for o in OUTCOMES):
            status = 0
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_errors = stack.owned_cleanup([])
        stack.TIMINGS["total"] = round(time.monotonic() - stack.START, 3)
        (stack.EVIDENCE / "timings.json").write_text(
            json.dumps(stack.TIMINGS, indent=2) + "\n"
        )
        passed = [o["case"] for o in OUTCOMES if o["status"] == "PASSED"]
        failed = [o["case"] for o in OUTCOMES if o["status"] == "FAILED"]
        outage = next((o for o in OUTCOMES if o["case"] == "registry-outage"), None)
        verdict = (
            "PASSED"
            if status == 0
            and not cleanup_errors
            and len(passed) == len(CASES) + 1
            and stack.TIMINGS["total"] < BUDGET
            else "FAILED"
        )
        summary = (
            f"user-paths-hermes {verdict}; passed {len(passed)}/{len(CASES) + 1}: "
            + ",".join(passed)
            + (f"; failed: {','.join(failed)}" if failed else "")
            + ("; registry-outage not reached" if outage is None else "")
        )
        (stack.EVIDENCE / "hermes/summary.txt").write_text(summary + "\n")
        print(summary, flush=True)
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))
    assert verdict == "PASSED", summary


if __name__ == "__main__":
    main()
