"""aweb-adzj.15.5 diagnostic, not a test and not for landing.

ComposeTimeoutTests runs `docker compose exec` under subprocess.run(timeout=3).
On timeout subprocess.run SIGKILLs only its child, the docker CLI. This measures
what happens to that CLI's docker-compose plugin child, and when: each round
runs the test's own probe, then, without killing anything, samples the probe's
process group until it is empty. The run past the remote command's 30 s shows
whether the plugin exits by itself or lives as long as the exec.

Each row: when the plugin was first and last seen, relative to the timeout,
with its ppid and state (Z = exited, awaiting reaping), and whether it was still
present at the probe's own exit, the instant the test looks.

DIAG_ROUNDS rounds unloaded, then DIAG_ROUNDS with one busy loop per CPU.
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
LIFETIME_BOUND = 40

PROBE = """
import json, subprocess, sys, time
started = time.monotonic()
try:
    subprocess.run(sys.argv[1:], capture_output=True, timeout=3)
except subprocess.TimeoutExpired as error:
    print(json.dumps({'timed_out': True, 'at': time.monotonic(),
                      'elapsed': time.monotonic() - started,
                      'ready': b'timeout-probe-ready' in (error.stdout or b'')}), flush=True)
else:
    print(json.dumps({'timed_out': False, 'at': time.monotonic()}), flush=True)
"""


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
        stdout, stderr = child.communicate(timeout=8)
        exited = time.monotonic()
        at_exit = group(child.pid)
        result = json.loads(stdout)
        first = last = None
        seen = []
        env_keys = None
        while time.monotonic() - result["at"] < LIFETIME_BOUND:
            rows = group(child.pid)
            now = time.monotonic() - result["at"]
            if not rows:
                break
            if first is None:
                first = now
                env_keys = plugin_env_keys(rows[0]["pid"])
            last = now
            states = [(r["comm"], r["ppid"], r["stat"]) for r in rows]
            if not seen or seen[-1]["rows"] != states:
                seen.append({"t": round(now, 4), "rows": states})
            time.sleep(0.005)
        survivors = group(child.pid)
        return {
            "load": load,
            "timed_out": result["timed_out"],
            "elapsed": round(result.get("elapsed", 0), 4),
            "ready": result.get("ready"),
            "probe_exit_after_timeout": round(exited - result["at"], 4),
            "present_at_probe_exit": [
                (r["comm"], r["ppid"], r["stat"]) for r in at_exit
            ],
            "first_seen": first and round(first, 4),
            "last_seen": last and round(last, 4),
            "transitions": seen,
            "plugin_env_keys": env_keys,
            "alive_at_bound": [(r["comm"], r["ppid"], r["stat"]) for r in survivors],
            "probe_stderr": stderr.strip()[-500:],
        }
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=5)


def main():
    docker = lambda *a: subprocess.run(
        [REAL, *a], check=True, capture_output=True, text=True, timeout=60
    )
    print(
        json.dumps(
            {
                "client": docker(
                    "version", "--format", "{{.Client.Version}}"
                ).stdout.strip(),
                "compose": docker("compose", "version", "--short").stdout.strip(),
                "pid1": Path("/proc/1/comm").read_text().strip(),
                "cpus": os.cpu_count(),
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
                            "command": ["sleep", "600"],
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
        try:
            docker(*args, "up", "-d")
            for load in ("none", "busy-per-cpu"):
                if load != "none":
                    busy = [
                        subprocess.Popen([sys.executable, "-c", "while True: pass"])
                        for _ in range(os.cpu_count() or 1)
                    ]
                for number in range(ROUNDS):
                    print(
                        json.dumps({"round": number, **one_round(command, load)}),
                        flush=True,
                    )
                for process in busy:
                    process.kill()
                    process.wait()
                busy = []
        finally:
            for process in busy:
                process.kill()
                process.wait()
            docker(*args, "down", "-v", "--remove-orphans")
            left = docker(
                "ps", "-aq", "--filter", "label=aweb.candidate-gate=" + PROJECT
            ).stdout.strip()
            print(json.dumps({"cleanup_containers": left}), flush=True)


if __name__ == "__main__":
    main()
