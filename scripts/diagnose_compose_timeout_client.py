"""aweb-adzj.15.5 diagnostic, not a test and not for landing.

ComposeTimeoutTests runs `docker compose exec` under subprocess.run(timeout=3).
On timeout subprocess.run SIGKILLs only its child, the docker CLI, reaps it and
raises. This measures what happens to that CLI's docker-compose plugin child,
and when: each round runs the test's own probe, then, killing nothing, samples
the probe's process group until it is empty or LIFETIME_BOUND passes. A bound
past the remote command's 30 s shows whether the plugin exits by itself or
lives as long as the exec.

Times are seconds after `timeout_caught`, the instant the probe's except clause
ran (after subprocess.run killed and reaped the CLI); CLOCK_MONOTONIC is shared
by every process on Linux. `requested_deadline` is the probe's start plus 3 s,
not subprocess.run's internal deadline. `probe_exiting` is the probe's last
statement; `exit_observed` is when communicate returned here. Every sample
records when its ps started and ended; sample 0 is the first post-exit
observation, the nearest this gets to the test's single check, not the exit
instant itself. State Z is exited, awaiting reaping.

DIAG_ROUNDS rounds unloaded, then DIAG_ROUNDS with one busy loop per CPU. A
round is comparable only if the probe timed out and the remote side was ready.
The worker lives for the whole bounded run; no round starts without a full
round of worker lifetime left. SIGTERM and SIGHUP unwind through the same
cleanup as an error: busy loops stopped, probe group killed, project down.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

REAL = os.environ.get("AWEB_CANDIDATE_REAL_DOCKER") or shutil.which("docker")
ROUNDS = int(os.environ.get("DIAG_ROUNDS", "10"))
PROJECT = "acwx-diag-" + uuid.uuid4().hex[:12]
PROBE_BOUND = 8
LIFETIME_BOUND = 40
# One round at most: the probe, the sampling window, the probe group's cleanup.
ROUND_BOUND = PROBE_BOUND + LIFETIME_BOUND + 5
SETUP_MARGIN = 120

PROBE = """
import json, subprocess, sys, time
started = time.monotonic()
try:
    subprocess.run(sys.argv[1:], capture_output=True, timeout=3)
except subprocess.TimeoutExpired as error:
    caught = time.monotonic()
    print(json.dumps({'timed_out': True, 'started': started, 'timeout_caught': caught,
                      'requested_deadline': started + 3,
                      'ready': b'timeout-probe-ready' in (error.stdout or b''),
                      'probe_exiting': time.monotonic()}), flush=True)
else:
    print(json.dumps({'timed_out': False, 'started': started,
                      'probe_exiting': time.monotonic()}), flush=True)
"""


class Terminated(BaseException):
    def __init__(self, signum):
        super().__init__(f"Terminated: signal {signum}")


def install_termination():
    def raise_terminated(signum, frame):
        raise Terminated(signum)

    signal.signal(signal.SIGTERM, raise_terminated)
    signal.signal(signal.SIGHUP, raise_terminated)


def start_busy(count, owned, popen=subprocess.Popen):
    """One busy loop per count, each kept in owned the moment it starts."""
    for _ in range(count):
        owned.append(popen([sys.executable, "-c", "while True: pass"]))


def stop_all(owned):
    """Kill and reap every owned process; one failure does not skip the rest."""
    errors = []
    for process in owned:
        try:
            process.kill()
            process.wait(timeout=10)
        except Exception as error:
            errors.append(f"pid {process.pid}: {error!r}")
    return errors


def teardown(owned, down):
    """Stop the owned processes, then bring the project down regardless."""
    errors = stop_all(owned)
    try:
        down()
    except Exception as error:
        errors.append(f"down: {error!r}")
    return errors


def comparable(result):
    return bool(result.get("timed_out") and result.get("ready"))


def worker_lifetime(rounds):
    return 2 * rounds * ROUND_BOUND + SETUP_MARGIN


def round_fits(started, lifetime, now=None):
    now = time.monotonic() if now is None else now
    return started + lifetime - now >= ROUND_BOUND


def group(pgid):
    out = subprocess.run(
        ["ps", "-eo", "pid=,ppid=,pgid=,stat=,comm="],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    ).stdout
    rows = []
    for line in out.splitlines():
        fields = line.split(None, 4)
        if len(fields) == 5 and int(fields[2]) == pgid:
            rows.append(
                {
                    "pid": int(fields[0]),
                    "ppid": int(fields[1]),
                    "stat": fields[3],
                    "comm": fields[4],
                }
            )
    return rows


def plugin_env_keys(pid):
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError as error:
        return f"unreadable: {error.__class__.__name__}"
    return sorted(
        item.split(b"=", 1)[0].decode()
        for item in raw.split(b"\0")
        if item.startswith(b"DOCKER_CLI_PLUGIN")
    )


def one_round(command, load):
    child = subprocess.Popen(
        [sys.executable, "-c", PROBE, *command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = child.communicate(timeout=PROBE_BOUND)
        exit_observed = time.monotonic()
        result = json.loads(stdout)
        row = {
            "load": load,
            "timed_out": result["timed_out"],
            "ready": result.get("ready"),
            "comparable": comparable(result),
            "probe_stderr": stderr.strip()[-500:],
        }
        if not result["timed_out"]:
            return row
        zero = result["timeout_caught"]
        rel = lambda t: round(t - zero, 4)
        row.update(
            {
                "requested_deadline": rel(result["requested_deadline"]),
                "probe_exiting": rel(result["probe_exiting"]),
                "exit_observed": rel(exit_observed),
            }
        )
        samples = []
        env_keys = None
        while True:
            started = time.monotonic()
            rows = group(child.pid)
            ended = time.monotonic()
            states = [(r["comm"], r["ppid"], r["stat"]) for r in rows]
            if rows and env_keys is None:
                env_keys = plugin_env_keys(rows[0]["pid"])
            if not samples or samples[-1]["rows"] != states or not rows:
                samples.append(
                    {"start": rel(started), "end": rel(ended), "rows": states}
                )
            else:
                samples[-1]["last_start"] = rel(started)
                samples[-1]["last_end"] = rel(ended)
            if not rows or ended - zero >= LIFETIME_BOUND:
                break
            time.sleep(0.005)
        present = [s for s in samples if s["rows"]]
        row.update(
            {
                "first_post_exit_sample": samples[0],
                "first_seen": present[0]["start"] if present else None,
                "last_seen": (
                    present[-1].get("last_end", present[-1]["end"]) if present else None
                ),
                "empty_at": None if samples[-1]["rows"] else samples[-1]["start"],
                "alive_at_bound": samples[-1]["rows"],
                "samples": samples,
                "plugin_env_keys": env_keys,
            }
        )
        return row
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=5)


def main():
    install_termination()
    docker = lambda *a: subprocess.run(
        [REAL, *a], check=True, capture_output=True, text=True, timeout=60
    )
    lifetime = worker_lifetime(ROUNDS)
    print(
        json.dumps(
            {
                "client": docker(
                    "version", "--format", "{{.Client.Version}}"
                ).stdout.strip(),
                "compose": docker("compose", "version", "--short").stdout.strip(),
                "pid1": Path("/proc/1/comm").read_text().strip(),
                "cpus": os.cpu_count(),
                "rounds_per_load": ROUNDS,
                "worker_lifetime": lifetime,
            }
        ),
        flush=True,
    )
    with tempfile.TemporaryDirectory() as tmp:
        compose = Path(tmp) / "compose.json"
        compose.write_text(
            json.dumps(
                {
                    "services": {
                        "worker": {
                            "image": "python:3.12-slim",
                            "command": ["sleep", str(lifetime)],
                            "labels": {"aweb.candidate-gate": PROJECT},
                            "mem_limit": "64m",
                            "pids_limit": 32,
                        }
                    }
                }
            )
        )
        args = ["compose", "-p", PROJECT, "-f", str(compose)]
        command = [
            REAL,
            *args,
            "exec",
            "-T",
            "worker",
            "python",
            "-u",
            "-c",
            'import time; print("timeout-probe-ready"); time.sleep(30)',
        ]
        busy = []
        errors = []
        try:
            docker(*args, "up", "-d")
            worker_started = time.monotonic()
            for load in ("none", "busy-per-cpu"):
                if load != "none":
                    start_busy(os.cpu_count() or 1, busy)
                for number in range(ROUNDS):
                    if not round_fits(worker_started, lifetime):
                        print(
                            json.dumps(
                                {
                                    "round": number,
                                    "load": load,
                                    "skipped": "worker lifetime",
                                }
                            ),
                            flush=True,
                        )
                        continue
                    print(
                        json.dumps({"round": number, **one_round(command, load)}),
                        flush=True,
                    )
                errors += stop_all(busy)
                busy.clear()
        finally:
            errors += teardown(
                busy, lambda: docker(*args, "down", "-v", "--remove-orphans")
            )
            try:
                left = docker(
                    "ps", "-aq", "--filter", "label=aweb.candidate-gate=" + PROJECT
                ).stdout.strip()
            except Exception as error:
                left = f"unreadable: {error!r}"
            print(
                json.dumps({"cleanup_containers": left, "cleanup_errors": errors}),
                flush=True,
            )
    if errors or left:
        sys.exit(1)


if __name__ == "__main__":
    main()
