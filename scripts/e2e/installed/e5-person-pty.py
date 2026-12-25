"""TEST ONLY: operator-side native enrollment adapter for fresh disposable roles.

Reuses cross-registry-human-journey.py's real PTY/Secret Service approach.
No container allocation, credential writing, native hooks or environment clearing.
The lane must review/allocate the roles and owns their removal after every result.
Automated fixture fingerprint confirmation is NOT independent human approval.
"""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import subprocess
import termios
import time


NATIVE_SHA = "ceecf3f6427512d0dbfcbb2450113f51ec0ee541122f18416937750c2f14755f"
IMAGE = "sha256:4f5c7cf2665d633207f75303f3e28ef56e897238fe8ae4eb571e39a71d087007"
READER_SHA = "b336cbb173d4bab043656ced1f0f7770e570d3dc126d6dc4d7508c307270bdd5"
MARKERS = (
    "OATS_INSTANCE_HOME",
    "OATS_INSTANCE",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_THREAD_ID",
)
BUS = "unix:path=/tmp/e5-person-bus"
RUNTIME = "/tmp/e5-person-runtime"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def terminal(argv, prompts=(), timeout=120):
    """Return exit/public output/prompt names; never retain a terminal transcript.

    prompts is an ordered list of (name, exact-pattern, answer). No answer is
    sent until its expected prompt matches. Unknown/reordered prompts time out
    without an answer. Timeout of docker exec can leave the remote command alive:
    stop the journey and let the lane destroy the disposable roles, never replay.
    """
    pid, fd = pty.fork()
    if pid == 0:
        attributes = termios.tcgetattr(0)
        attributes[3] &= ~termios.ECHO
        termios.tcsetattr(0, termios.TCSANOW, attributes)
        os.execvp(argv[0], argv)
    pending, public, matched = "", "", []
    deadline = time.monotonic() + timeout
    status = None
    error = None
    try:
        while True:
            require(
                time.monotonic() < deadline,
                "terminal deadline; remote effect may still complete",
            )
            if select.select(
                [fd], [], [], min(0.1, max(0, deadline - time.monotonic()))
            )[0]:
                try:
                    chunk = os.read(fd, 4096)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    break
                pending += chunk.decode("utf-8", errors="replace").replace("\r", "")
                require(len(public) + len(pending) < 524288, "terminal output limit")
                if len(matched) < len(prompts):
                    name, pattern, answer = prompts[len(matched)]
                    match = re.search(pattern, pending)
                    if match:
                        public += pending[: match.start()]
                        pending = pending[match.end() :]
                        matched.append(name)
                        # Like pexpect's delaybeforesend: the native prints its
                        # password prompt immediately before disabling echo.
                        time.sleep(0.05)
                        os.write(fd, answer.encode() + b"\n")
        while status is None:
            ended, candidate = os.waitpid(pid, os.WNOHANG)
            if ended:
                status = candidate
            else:
                require(
                    time.monotonic() < deadline,
                    "terminal deadline; remote effect may still complete",
                )
                time.sleep(0.01)
    except (RuntimeError, OSError, KeyboardInterrupt) as exc:
        error = str(exc) or "terminal interrupted; remote effect may still complete"
    finally:
        if status is None:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
        os.close(fd)
    output = public + pending
    # Even a broken peer which echoes a secret must not publish it. The
    # secret-bearing capture is discarded, rather than logged on failure.
    for name, _, answer in prompts:
        if name in ("choose", "repeat", "unlock") and answer in output:
            output = ""
            error = "terminal echoed fixture secret; output discarded"
    if len(matched) != len(prompts) and error is None:
        error = "expected prompt sequence not completed"
    return {
        "exit": os.waitstatus_to_exitcode(status),
        "stdout": output,
        "prompts": matched,
        "error": error,
    }


def json_answer(result):
    """One JSON object among native public lines: a terminal shows the command's
    standard error too, before its answer and after it."""
    text = result["stdout"]
    starts = [m.start() for m in re.finditer(r"(?m)^\{", text)]
    require(len(starts) == 1, "native answer did not contain exactly one JSON object")
    answer, end = json.JSONDecoder().raw_decode(text, starts[0])
    require(
        text[end:].lstrip("\r")[:1] in ("", "\n"),
        "text follows the JSON answer on its line",
    )
    require(isinstance(answer, dict), "native JSON answer is not an object")
    return answer


class Journey:
    def __init__(self, options):
        self.options = options
        self.out = Path(options.output)
        self.out.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.passphrase = secrets.token_urlsafe(32)
        self.exchange = Path(options.exchange).resolve(strict=True)
        require(not any(self.exchange.iterdir()), "exchange must be fresh and empty")
        self.events = []

    def plain(self, role, argv, *, data=None):
        result = subprocess.run(
            ["docker", "exec", "-i", role, *argv],
            input=data,
            capture_output=True,
            timeout=30,
        )
        require(
            result.returncode == 0,
            "fixture setup/read failed (no command output retained)",
        )
        return result.stdout.decode()

    def inspect(self, role):
        result = subprocess.run(
            ["docker", "inspect", role], capture_output=True, text=True, timeout=30
        )
        require(result.returncode == 0, "role inspection failed")
        (info,) = json.loads(result.stdout)
        require(info["Name"].startswith("/e5p-"), "role is not a dedicated e5p fixture")
        require(
            info["Image"] == IMAGE and info["State"]["Running"],
            "wrong image or stopped role",
        )
        require(not info["HostConfig"]["Privileged"], "privileged role refused")
        env = dict(line.split("=", 1) for line in info["Config"]["Env"] if "=" in line)
        require(
            not any(
                env.get(key, "").strip()
                for key in (
                    *MARKERS,
                    "AWEB_IDENTITY_HOME",
                    "AWEB_STANDING_IDENTITY_HOME",
                )
            ),
            "role has an agent marker or implicit identity selector; do not clear it",
        )
        mounts = {m["Destination"]: m for m in info["Mounts"]}
        require(
            mounts.get("/exchange", {}).get("Source") == str(self.exchange),
            "exchange mount differs",
        )
        require(
            not mounts.get("/usr/local/bin/aweb", {}).get("RW", True),
            "native binary must be read-only",
        )
        require(
            self.plain(role, ["sha256sum", "/usr/local/bin/aweb"]).split()[0]
            == NATIVE_SHA,
            "shipped native binary differs",
        )
        return info["Id"]

    def call(self, label, role, args, prompts=(), *, refused=False, marker=False):
        container = self.options.person if role == "person" else self.options.root
        argv = ["docker", "exec", "-it", "-w", "/exchange"]
        if role == "person":
            argv += [
                "-e",
                "DBUS_SESSION_BUS_ADDRESS=" + BUS,
                "-e",
                "XDG_RUNTIME_DIR=" + RUNTIME,
            ]
        if marker:
            argv += ["-e", "OATS_INSTANCE=engineering-guard-control"]
        argv += [container, "/usr/local/bin/aweb"]
        if role == "root":
            argv += ["--identity-home", "/a"]
        result = terminal(argv + args, prompts)
        self.events.append({"step": label, **result})
        (self.out / (label + ".json")).write_text(json.dumps(result, indent=2) + "\n")
        require(result["error"] is None, label + ": " + str(result["error"]))
        if refused:
            require(
                result["exit"] > 0 and "human_approval_required" in result["stdout"],
                label + ": expected ordinary human approval refusal",
            )
        else:
            require(
                result["exit"] == 0, label + ": command failed; inspect public result"
            )
        return result

    def run(self):
        o = self.options
        require(o.root != o.person, "root and person must be distinct roles")
        root_id, person_id = self.inspect(o.root), self.inspect(o.person)
        require(root_id != person_id, "root and person alias the same container")
        self.plain(
            o.person,
            [
                "sh",
                "-eu",
                "-c",
                'test "$(id -u)" != 0; test ! -e "$HOME/.awid"; '
                "test ! -e /tmp/e5-person-bus; mkdir -m 700 /tmp/e5-person-runtime",
            ],
        )
        self.plain(
            o.person,
            ["dbus-daemon", "--session", "--fork", "--nopidfile", "--address=" + BUS],
        )
        session = [
            "env",
            "DBUS_SESSION_BUS_ADDRESS=" + BUS,
            "XDG_RUNTIME_DIR=" + RUNTIME,
        ]
        # EOF terminates the collection password, no newline. It is unrelated
        # to the native human passphrase, and neither goes in argv/env/evidence.
        self.plain(
            o.person,
            session + ["gnome-keyring-daemon", "--unlock", "--components=secrets"],
            data=secrets.token_bytes(32).hex().encode(),
        )
        self.plain(
            o.person,
            session + ["gnome-keyring-daemon", "--start", "--components=secrets"],
        )
        domain = o.domain
        self.call(
            "marker-init",
            "person",
            ["id", "human", "init", "--domain", domain, "--json"],
            refused=True,
            marker=True,
        )
        prepared = json_answer(
            self.call(
                "prepare",
                "person",
                ["id", "human", "init", "--domain", domain, "--json"],
                [
                    (
                        "choose",
                        r"Choose a passphrase for your human key did:aw:[A-Za-z0-9]+ \(at least 12 characters\): ",
                        self.passphrase,
                    ),
                    (
                        "repeat",
                        re.escape("Type the passphrase again: "),
                        self.passphrase,
                    ),
                ],
            )
        )
        require(
            prepared.get("status") == "prepared"
            and prepared.get("domain") == domain
            and str(prepared.get("id", "")).startswith("did:aw:")
            and str(prepared.get("did_key", "")).startswith("did:key:"),
            "wrong prepared person",
        )
        invitation = json_answer(
            self.call(
                "invite",
                "root",
                [
                    "id",
                    "child",
                    "invite",
                    "--as-root",
                    "--domain",
                    domain,
                    "--kind",
                    "human",
                    "--recipient",
                    "E5 synthetic person",
                    "--json",
                ],
            )
        )
        require(
            invitation.get("kind") == "human"
            and invitation.get("domain") == domain
            and invitation.get("parent") == {"kind": "namespace", "id": domain}
            and bool(invitation.get("invitation_id")),
            "wrong root invitation",
        )
        selector = ["--human", prepared["id"], "--human-domain", domain]
        unlock = [
            ("unlock", re.escape("Passphrase for that human key: "), self.passphrase)
        ]
        request = json_answer(
            self.call(
                "request",
                "person",
                [
                    "id",
                    "parent",
                    "request",
                    *selector,
                    "--root-parent",
                    "--domain",
                    domain,
                    "--invitation-id",
                    invitation["invitation_id"],
                    "--out",
                    "p-request.json",
                    "--json",
                ],
                unlock,
            )
        )
        require(
            request.get("id") == prepared["id"]
            and request.get("kind") == "human"
            and request.get("invitation_id") == invitation["invitation_id"]
            and bool(request.get("request_id"))
            and re.fullmatch(
                r"[0-9a-f]{8}(?:-[0-9a-f]{8}){3}", request.get("fingerprint", "")
            ),
            "wrong request",
        )
        receive = json_answer(
            self.call(
                "receive",
                "root",
                [
                    "id",
                    "child",
                    "receive",
                    "p-request.json",
                    "--as-root",
                    "--domain",
                    domain,
                    "--json",
                ],
            )
        )
        for field in ("id", "kind", "invitation_id", "request_id", "fingerprint"):
            require(
                receive.get(field) == request[field],
                "received request differs: " + field,
            )
        require(
            receive.get("state") == "pending"
            and receive.get("domain") == domain
            and receive.get("parent") == invitation["parent"],
            "received parent/state differs",
        )
        approve = [
            "id",
            "child",
            "approve",
            request["request_id"],
            "--as-root",
            "--domain",
            domain,
            "--out",
            "p-response.json",
        ]
        self.call("marker-approve", "root", approve, refused=True, marker=True)
        prompt = re.escape(
            "Fingerprint "
            + request["fingerprint"]
            + ". Does it match what E5 synthetic person told you? [y/N] "
        )
        self.call(
            "decline", "root", approve, [("fingerprint", prompt, "n")], refused=True
        )
        require(
            not (self.exchange / "p-response.json").exists(), "decline wrote a response"
        )
        pending = json_answer(
            self.call(
                "pending",
                "root",
                [
                    "id",
                    "child",
                    "show",
                    request["request_id"],
                    "--as-root",
                    "--domain",
                    domain,
                    "--json",
                ],
            )
        )
        require(
            pending.get("state") == "pending"
            and pending.get("request_id") == request["request_id"],
            "decline did not preserve the pending original",
        )
        self.call("approve", "root", approve, [("fingerprint", prompt, "y")])
        original = (self.exchange / "p-response.json").read_bytes()
        self.call("approve-retry", "root", [*approve[:-1], "p-response-retry.json"])
        require(
            (self.exchange / "p-response-retry.json").read_bytes() == original,
            "approval retry changed bytes",
        )
        response = json.loads(original)
        require(
            response.get("request_id") == request["request_id"],
            "response correlation differs",
        )
        imported = json_answer(
            self.call(
                "import",
                "person",
                [
                    "id",
                    "parent",
                    "import",
                    "p-response.json",
                    *selector,
                    "--domain",
                    domain,
                    "--registry",
                    o.registry,
                    "--json",
                ],
                unlock,
            )
        )
        require(
            imported.get("id") == prepared["id"]
            and imported.get("request_id") == request["request_id"]
            and imported.get("registration") == "registered"
            and bool(imported.get("registered_at")),
            "import not registered",
        )
        retry = json_answer(
            self.call(
                "import-retry",
                "person",
                [
                    "id",
                    "parent",
                    "import",
                    "p-response.json",
                    *selector,
                    "--domain",
                    domain,
                    "--registry",
                    o.registry,
                    "--json",
                ],
            )
        )
        require(retry == imported, "retained import receipt changed")
        require(
            self.plain(o.person, ["sha256sum", "/b7-person-read"]).split()[0]
            == READER_SHA,
            "readback helper differs",
        )
        read = subprocess.run(
            [
                "docker",
                "exec",
                o.person,
                "/b7-person-read",
                "--domain",
                domain,
                "--registry",
                o.registry,
                "--response",
                "/exchange/p-response.json",
                "--id",
                prepared["id"],
                "--key",
                prepared["did_key"],
            ],
            capture_output=True,
            text=True,
            timeout=90,
        )
        (self.out / "current-read.json").write_text(read.stdout)
        require(
            read.returncode == 0 and json.loads(read.stdout).get("ok") is True,
            "independent registry read failed",
        )
        (self.out / "result.json").write_text(
            json.dumps(
                {
                    "ok": True,
                    "profile": "synthetic native first-person",
                    "native_sha256": NATIVE_SHA,
                    "response_sha256": hashlib.sha256(original).hexdigest(),
                    "root_container": root_id,
                    "person_container": person_id,
                    "human_approval_tested": False,
                    "usability_tested": False,
                },
                indent=2,
            )
            + "\n"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "person", "domain", "registry", "exchange", "output"):
        parser.add_argument("--" + name, required=True)
    options = parser.parse_args()
    journey = Journey(options)
    try:
        journey.run()
    except (
        RuntimeError,
        OSError,
        ValueError,
        subprocess.TimeoutExpired,
        KeyboardInterrupt,
    ) as exc:
        # No traceback, terminal buffer, keyring output or secret on failure.
        (journey.out / "failure.json").write_text(
            json.dumps(
                {
                    "ok": False,
                    "error": str(exc),
                    "last_step": journey.events[-1]["step"]
                    if journey.events
                    else "setup",
                    "remote_may_continue": True,
                    "action": "retain failure; lane removes roles; no replay",
                }
            )
            + "\n"
        )
        raise SystemExit(1)


if __name__ == "__main__":
    main()
