"""Step 5, a person starts a team agent, installed: the kernel's own spawn of a seat in the machine role's container,
through the release pair's aweb and its framework bundle, and the judges of what that start leaves.

The setup is the attended lane's (user_paths_attended_seat.py workspace and spawn stages), in one container:
- the oats.framework package is the pair's framework source (`git archive <source_revision>:framework/oats-package`),
  committed, and its tree checked against the source's;
- the workspace is one soul, `seat`, with aweb.messaging from that package, and the team as its default;
- the deployment syncs it, sets a launch configuration that never runs (the spawn is --no-launch), and records the
  host settings with `oats settings set aweb.messaging`;
- `aweb spawn --no-launch` runs aweb.messaging's seat start, within the kernel's 120 s hook.
Only the host settings differ between a self-hosted team (an admission route of the team's own) and a hosted one.

The judges read the shapes the client and the seat start write: aweb id_team_admit_guarded.go (guardedAdmitOutput,
admitEffectArguments), id_team_fetch_guarded.go (guardedFetchOutput) and aweb.messaging lib/receipt.mjs (STEPS, the
NN-result.json names)."""

import hashlib
import json
import stat
import subprocess
import time
from pathlib import Path

# aweb.messaging lib/receipt.mjs STEPS: the seat start's steps, in order; step N's files are NN-intent.json and
# NN-result.json under ARTIFACTS in the instance home.
STEPS = [
    "create",
    "invite",
    "request",
    "receive",
    "approve",
    "import",
    "admit",
    "certificate",
    "connect",
    "wake",
]
ARTIFACTS = ".aweb-seat-binding-v1"
SEAT_HOME = ".aweb-standing-seat"
SOUL = "seat"
LAUNCH = "no-harness"
SURFACE = {"name": "standing-seat-binding", "version": 1}
SETTLED = {"admitted", "recovered", "already_admitted"}
# The Hermes platform for a standing seat, in the pair's source; Hermes itself, in the machine image
# (machine.Dockerfile): its home, as its own installer leaves it, and its command.
PLATFORM = "packages/hermes-aweb-platform-standing"
HERMES_HOME = "/home/machine/.hermes"
HERMES = f"{HERMES_HOME}/hermes-agent/.hermes/bin/hermes"
# The kernel's hook has 120 s; the spawn around it, its sync and its readback get more.
SPAWN_TIMEOUT = 300


class Refused(Exception):
    """A step 5 judge's refusal: what was read, and what was expected."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(*argv: str, cwd: Path) -> str:
    """Git with no automatic maintenance: a commit would otherwise start a detached repack that rewrites the
    staged repository while it is opened or copied (maintenance.auto; gc.auto for gits before maintenance)."""
    return subprocess.run(
        [
            "git",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "-c",
            "user.name=installed journeys",
            "-c",
            "user.email=journeys@invalid",
            *argv,
        ],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def build_package(repo: Path, revision: str, dest: Path) -> dict:
    """The oats.framework package at REVISION of REPO, as a git repository at DEST: the source's
    framework/oats-package, committed; its commit and tree, the tree checked to be the source's."""
    dest.mkdir(parents=True)
    archive = subprocess.run(
        ["git", "archive", revision, "framework/oats-package"],
        cwd=repo,
        check=True,
        capture_output=True,
    ).stdout
    subprocess.run(
        ["tar", "-x", "-C", str(dest), "--strip-components=1"],
        input=archive,
        check=True,
    )
    git("init", "-q", cwd=dest)
    git("add", "-A", cwd=dest)
    git("commit", "-qm", f"oats.framework at {revision}", cwd=dest)
    source = git("rev-parse", f"{revision}:framework/oats-package", cwd=repo)
    tree = git("rev-parse", "HEAD:oats-package", cwd=dest)
    if tree != source:
        raise Refused(f"the package tree is {tree}, not {revision}'s {source}")
    return dict(commit=git("rev-parse", "HEAD", cwd=dest), tree=tree)


def write_workspace(
    dest: Path, at: str, package_at: str, package_commit: str, team_id: str
) -> None:
    """The workspace host at DEST, which the deployment names as file://AT: one soul, seat, whose aweb.messaging
    comes from the oats.framework package at file://PACKAGE_AT, and TEAM_ID as its default team."""
    (dest / "souls" / SOUL).mkdir(parents=True)
    (dest / "oats-workspace.yaml").write_text(
        "schemaVersion: 2\n"
        "name: installed\n"
        f"members:\n  - file://{at}\n"
        f"packages:\n  oats.framework: git:file://{package_at}@{package_commit}\n"
        f'teams:\n  team: {{ team: "{team_id}", description: the team the seat joins }}\n'
        "defaultTeam: team\n"
    )
    (dest / "oats-membership.yaml").write_text(
        f"schemaVersion: 2\nworkspace: file://{at}\n"
    )
    (dest / "souls" / SOUL / "soul.yaml").write_text(
        f"schemaVersion: 2\nname: {SOUL}\ndescription: The person's team agent\n"
        "work: directory\nknowledge: none\n"
        "capabilities:\n  aweb.messaging: { from: package }\n"
    )
    (dest / "souls" / SOUL / "AGENTS.md").write_text(
        "# Seat\n\nThe person's team agent.\n"
    )
    git("init", "-q", cwd=dest)
    git("add", "-A", cwd=dest)
    git("commit", "-qm", "the installed journey's workspace", cwd=dest)


class Seat:
    """The seat start in CONTAINER, as its user whose home is HOME: CALL is the journey's numbered call (name, argv,
    stdin=None, binary=False, timeout=None) -> CompletedProcess; INSTALLED is where the pair was installed (its
    aweb and its framework)."""

    def __init__(self, call, container: str, home: str, installed: str):
        self.call, self.container, self.home = call, container, home
        self.aweb, self.framework = (
            f"{installed}/aweb",
            f"{installed}/framework/aweb-framework",
        )
        self.oats = f"{home}/oats"
        # The journey's own record of the gateway it starts, apart from HERMES_HOME, where Hermes keeps files of
        # its own by the same names.
        self.gateway = f"{home}/gateway"
        self.deployment = f"{self.oats}/deployment"

    def exec(
        self, *argv: str, workdir: str | None = None, stdin: bool = False
    ) -> list[str]:
        return [
            "docker",
            "exec",
            *(["-i"] if stdin else []),
            "-w",
            workdir or self.home,
            self.container,
            *argv,
        ]

    def ok(
        self,
        name: str,
        argv: list[str],
        stdin: str | None = None,
        timeout: float | None = None,
    ) -> str:
        result = self.call(name, argv, stdin, timeout=timeout)
        if result.returncode:
            raise Refused(
                f"{name}: exited {result.returncode}: {result.stderr.strip()[:600]} {result.stdout.strip()[-600:]}"
            )
        return result.stdout

    def write(self, name: str, path: str, text: str) -> None:
        """TEXT at PATH as the container's user, mode 0600: under a temporary name, then renamed into place."""
        script = 'umask 077; cat > "$1.part"; mv "$1.part" "$1"'
        self.ok(
            name, self.exec("sh", "-eu", "-c", script, "sh", path, stdin=True), text
        )

    def read(self, name: str, path: str) -> bytes:
        result = self.call(name, self.exec("cat", path), binary=True)
        if result.returncode:
            raise Refused(
                f"{name}: reading {path} exited {result.returncode}: {result.stderr.strip()[:400]}"
            )
        return result.stdout

    def oats_cli(self, name: str, *argv: str, timeout: float | None = None) -> str:
        return self.ok(
            name,
            self.exec("node", self.framework, *argv, workdir=self.deployment),
            timeout=timeout,
        )

    def deploy(self, staged: str) -> dict:
        """The deployment of the workspace host and package STAGED (a directory the container can read, holding
        host/ and package/), copied into the user's own home; synced, with the launch configuration that never
        runs. The sync's answer."""
        self.ok(
            "seat-stage",
            self.exec(
                "sh",
                "-eu",
                "-c",
                'mkdir -p "$2" && cp -a "$1/host" "$1/package" "$2/"',
                "sh",
                staged,
                self.oats,
            ),
        )
        self.ok("seat-deployment", self.exec("mkdir", "-p", self.deployment))
        self.write(
            "seat-local",
            f"{self.deployment}/oats-local.yaml",
            f"schemaVersion: 2\nworkspace: file://{self.oats}/host\n",
        )
        synced = json.loads(self.oats_cli("seat-sync", "sync", "--json", timeout=300))
        launch = f"{self.oats}/launch-config.json"
        self.write(
            "seat-launch-config",
            launch,
            json.dumps(dict(harness="claude", executable="/bin/false")) + "\n",
        )
        self.oats_cli(
            "seat-launch-set", "launch-config", "set", LAUNCH, "--file", launch
        )
        return synced

    def settings(self, values: dict) -> None:
        for key, value in values.items():
            self.oats_cli(
                f"seat-setting-{key}", "settings", "set", "aweb.messaging", key, value
            )

    def spawn(self) -> subprocess.CompletedProcess:
        """The kernel's spawn of the seat, which runs aweb.messaging's seat start; its raw result."""
        argv = [
            self.aweb,
            "--json",
            "spawn",
            SOUL,
            "first mail",
            "--launch-config",
            LAUNCH,
            "--no-launch",
        ]
        return self.call(
            "seat-spawn",
            self.exec(*argv, workdir=self.deployment),
            timeout=SPAWN_TIMEOUT,
        )

    def instance_home(self) -> str:
        listed = self.ok(
            "seat-instances",
            self.exec("ls", f"{self.deployment}/agents/{SOUL}/instances"),
        )
        homes = listed.split()
        if len(homes) != 1:
            raise Refused(f"the spawn made the instance homes {homes}, not one")
        return f"{self.deployment}/agents/{SOUL}/instances/{homes[0]}"

    def hermes(
        self, name: str, hermes_home: str, *argv: str, environment: tuple[str, ...] = ()
    ) -> str:
        """Hermes as the machine user, in its own HERMES_HOME."""
        command = [
            "env",
            f"HERMES_HOME={hermes_home}",
            "HERMES_SKIP_UPDATE_CHECK=1",
            *environment,
            HERMES,
            *argv,
        ]
        return self.ok(name, self.exec(*command))

    def install_platform(
        self, hermes_home: str, repository: str, seat_home: str
    ) -> None:
        """The standing platform installed from the git repository REPOSITORY, as its README says, for the seat
        home SEAT_HOME through the pair's aweb, with strict team access."""
        self.hermes(
            "hermes-plugin-install",
            hermes_home,
            "plugins",
            "install",
            f"file://{repository}",
            "--enable",
            environment=("AWEB_STANDING_PLATFORM_ENABLED=true",),
        )
        for key, value in (
            ("AWEB_STANDING_PLATFORM_ENABLED", "true"),
            ("AWEB_STANDING_IDENTITY_HOME", seat_home),
            ("AWEB_STANDING_CLIENT", self.aweb),
            ("AWEB_STANDING_ALLOW_ALL_USERS", "false"),
            ("AWEB_STANDING_ALLOWED_USERS", ""),
            ("AWEB_STANDING_ALLOW_TEAM", "true"),
        ):
            self.hermes(
                f"hermes-config-{key}", hermes_home, "config", "set", key, value
            )

    def start_gateway(self, hermes_home: str) -> None:
        """`hermes gateway run`, detached: in self.gateway, its output in out, its pid in pid and, once it ends,
        its exit status in exit. Returns once the pid is recorded."""
        script = (
            'mkdir -p "$3"; cd "$1"; nohup sh -c \''
            'HERMES_HOME="$1" HERMES_SKIP_UPDATE_CHECK=1 "$2" gateway run > "$3/out" 2>&1 < /dev/null &'
            ' echo $! > "$3/pid.part"; mv "$3/pid.part" "$3/pid";'
            ' wait $!; echo $? > "$3/exit"\' sh "$1" "$2" "$3" > /dev/null 2>&1 &'
            ' i=0; while [ ! -s "$3/pid" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done;'
            ' test -s "$3/pid"'
        )
        self.ok(
            "hermes-gateway-start",
            self.exec(
                "sh", "-eu", "-c", script, "sh", hermes_home, HERMES, self.gateway
            ),
        )

    def gateway_state(self, hermes_home: str) -> tuple[bool, dict, str]:
        """Outside the numbered calls: whether the gateway's process is alive, its gateway_state.json (empty until
        written) and the end of its output."""
        script = (
            'if kill -0 "$(cat "$2/pid")" 2>/dev/null; then echo alive; else echo dead; fi;'
            ' cat "$1/gateway_state.json" 2>/dev/null; echo; echo "--- output"; tail -n 30 "$2/out" 2>/dev/null'
        )
        out = subprocess.run(
            self.exec("sh", "-u", "-c", script, "sh", hermes_home, self.gateway),
            capture_output=True,
            encoding="utf-8",
            # Read while the gateway writes it: its last character may not be whole yet.
            errors="replace",
        ).stdout
        head, _, tail = out.partition("--- output\n")
        alive, _, state = head.partition("\n")
        try:
            parsed = json.loads(state) if state.strip() else {}
        except json.JSONDecodeError:
            parsed = {}
        return (
            alive.strip() == "alive",
            parsed if isinstance(parsed, dict) else {},
            tail,
        )

    def wait_connected(self, hermes_home: str, timeout: float) -> dict:
        """The gateway's state once the standing platform's stream is connected, read each second for at most
        TIMEOUT seconds. A gateway that exits first, or never connects, stops the journey with its output."""
        deadline = time.monotonic() + timeout
        while True:
            alive, state, tail = self.gateway_state(hermes_home)
            if stream_connected(state):
                return state
            if not alive:
                raise Refused(
                    f"the Hermes gateway exited before its stream connected: {tail.strip()[-1500:]}"
                )
            if time.monotonic() > deadline:
                raise Refused(
                    f"the Hermes gateway's stream did not connect in {timeout} s: {state} {tail.strip()[-1500:]}"
                )
            time.sleep(1)

    def wait_replied(
        self,
        hermes_home: str,
        seat_home: str,
        conversation_id: str,
        sent_id: str,
        timeout: float,
    ) -> None:
        """Returns once the seat's reply to SENT_ID is in CONVERSATION_ID at the service, for at most TIMEOUT
        seconds: Hermes's log says it is sending its response there, then the seat reads its own conversation,
        which acknowledges nothing. Looked at each second, outside the numbered calls. A gateway that exits first
        stops the journey with its output."""
        sending = rf"Sending response \([0-9]+ chars\) to mail:{conversation_id}$"
        log = f"{hermes_home}/logs/gateway.log"
        read = [self.aweb, "--identity-home", seat_home, "mail", "show"]
        read += ["--conversation-id", conversation_id, "--json"]
        deadline = time.monotonic() + timeout
        responded, said = False, ""
        while True:
            responded = responded or not (
                subprocess.run(
                    self.exec("grep", "-qE", sending, log), capture_output=True
                ).returncode
            )
            if responded:
                shown = subprocess.run(self.exec(*read), capture_output=True, text=True)
                said = f"{shown.stdout.strip()[-600:]} {shown.stderr.strip()[-600:]}"
                try:
                    answer = json.loads(shown.stdout)
                except json.JSONDecodeError:
                    answer = {}
                if replied(answer, conversation_id, sent_id):
                    return
            alive, _, tail = self.gateway_state(hermes_home)
            if not alive:
                raise Refused(
                    f"the Hermes gateway exited before it replied: {tail.strip()[-1500:]}"
                )
            if time.monotonic() > deadline:
                raise Refused(
                    f"no reply in {timeout} s (Hermes sent a response: {responded}): {said} {tail.strip()[-1500:]}"
                )
            time.sleep(1)

    def stop_gateway(self, hermes_home: str) -> dict:
        """The gateway stopped: whether it was still running, its exit status if it ended, and the
        end of its output and of Hermes's log, which says why a stream was refused."""
        script = (
            'pid="$(cat "$1/pid" 2>/dev/null)";'
            ' if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then echo running; kill "$pid"; else echo exited; fi;'
            ' i=0; while [ ! -s "$1/exit" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done;'
            ' if [ -s "$1/exit" ]; then echo "exit $(cat "$1/exit")"; else echo "exit none"; fi;'
            ' echo "--- output"; tail -n 60 "$1/out" 2>/dev/null;'
            ' echo "--- log"; tail -n 80 "$2/logs/gateway.log" 2>/dev/null || true'
        )
        return stop_report(
            self.ok(
                "hermes-gateway-stop",
                self.exec("sh", "-u", "-c", script, "sh", self.gateway, hermes_home),
            )
        )

    def wake_status(self, home: str) -> dict:
        """The installed client's own read of HOME's wake registration and readiness."""
        return json.loads(
            self.ok(
                "seat-wake-status",
                self.exec(self.aweb, "wake", "status", "--home", home, "--json"),
            )
        )

    def names(self, name: str, path: str) -> list[str]:
        """The entries of the directory PATH, hidden ones included."""
        return self.ok(name, self.exec("ls", "-A", path)).split()

    def results(self, home: str) -> dict:
        """Every step's result file the seat start kept, by name; a missing one is absent."""
        files = {}
        for i in range(1, len(STEPS) + 1):
            name = f"{i:02d}-result.json"
            result = self.call(
                f"seat-result-{i:02d}", self.exec("cat", f"{home}/{ARTIFACTS}/{name}")
            )
            if result.returncode == 0:
                files[name] = json.loads(result.stdout)
        return files


def check_handoff_request(raw: bytes, copied: bytes, team_id: str) -> dict:
    """The admit request a hand-off seat start writes (the admit effect's input) and the copy its key's holder runs:
    the same bytes; this binding's hand-off to TEAM_ID, the seat's admit by its own key. Its facts."""
    if sha256(copied) != sha256(raw):
        raise Refused(
            f"the holder's copy has sha256 {sha256(copied)}, not the request's {sha256(raw)}"
        )
    request = json.loads(raw)
    binding, call = request.get("binding") or {}, request.get("call") or {}
    team, arguments = binding.get("team") or {}, call.get("arguments") or {}
    seat = (request.get("seat") or {}).get("did_key")
    name, namespace = team_id.split(":", 1)
    if (
        request.get("surface") != SURFACE
        or request.get("mode") != "effect"
        or team.get("id") != team_id
        or team.get("admission") != "handoff"
        or team.get("admission_home") is not None
        or call.get("operation") != "admit"
        or arguments.get("team") != name
        or arguments.get("namespace") != namespace
        or not seat
        or arguments.get("did") != seat
        or not arguments.get("name")
        or not binding.get("binding_id")
        or not call.get("attempt_key")
    ):
        raise Refused(
            f"the hand-off request is not a seat's admit to {team_id}: {request}"
        )
    return dict(
        binding_id=binding["binding_id"],
        attempt_key=call["attempt_key"],
        seat=seat,
        alias=arguments["name"],
        sha256=sha256(raw),
        team=name,
        namespace=namespace,
    )


def run_again(answer: dict) -> bool:
    """An admission not settled yet: pending, or the team's founding busy (seat_binding_unavailable). The seat start
    reads its answer once, so the holder runs the same request again rather than hand this back."""
    error = answer.get("error")
    if isinstance(error, dict):
        return error.get("code") == "seat_binding_unavailable"
    return answer.get("status") == "pending"


def check_admitted(answer: dict, exit_code: int, request: dict, team_id: str) -> dict:
    """The holder's guarded admit of the handed-off request: settled and current, this binding's attempt of that
    request's exact bytes, admitting the seat's own key to TEAM_ID. Its admission."""
    admission = answer.get("admission") or {}
    if (
        exit_code != 0
        or answer.get("surface") != SURFACE
        or answer.get("mode") != "effect"
        or answer.get("operation") != "admit"
        or answer.get("binding_id") != request["binding_id"]
        or answer.get("attempt_key") != request["attempt_key"]
        or answer.get("intent_sha256") != request["sha256"]
        or answer.get("status") not in SETTLED
        or answer.get("registration") != "current"
        or admission.get("team_id") != team_id
        or admission.get("member_did_key") != request["seat"]
        or not admission.get("certificate_id")
    ):
        raise Refused(
            f"the admission exited {exit_code} with {answer}; expected {request['seat']} admitted to {team_id}"
        )
    return admission


def stage_platform(repo: Path, revision: str, dest: Path) -> dict:
    """The Hermes standing platform at REVISION of REPO as a git repository at DEST, as its README installs it: the
    plugin directory and the repository LICENSE, committed, readable by every user. Its commit, and the source
    tree it was checked against (every file of the plugin at REVISION, byte for byte)."""
    dest.mkdir(parents=True)
    archive = subprocess.run(
        ["git", "archive", f"{revision}:{PLATFORM}"],
        cwd=repo,
        check=True,
        capture_output=True,
    ).stdout
    subprocess.run(["tar", "-x", "-C", str(dest)], input=archive, check=True)
    (dest / "LICENSE").write_bytes(
        subprocess.run(
            ["git", "show", f"{revision}:LICENSE"],
            cwd=repo,
            check=True,
            capture_output=True,
        ).stdout
    )
    git("init", "-q", cwd=dest)
    git("add", "-A", cwd=dest)
    git("commit", "-qm", f"{PLATFORM} at {revision}", cwd=dest)
    source = git("ls-tree", "-r", f"{revision}:{PLATFORM}", cwd=repo)
    staged = "\n".join(
        line
        for line in git("ls-tree", "-r", "HEAD", cwd=dest).splitlines()
        if not line.endswith("\tLICENSE")
    )
    if staged != source:
        raise Refused(f"the staged platform is not {revision}'s {PLATFORM}")
    readable(dest)
    return dict(
        commit=git("rev-parse", "HEAD", cwd=dest),
        source_tree=git("rev-parse", f"{revision}:{PLATFORM}", cwd=repo),
    )


def check_delivered(answer: dict, exit_code: int, seat_did: str) -> tuple[str, str]:
    """A person's `mail send` to the seat: delivered to the seat's own key. Its message and conversation ids."""
    if (
        exit_code != 0
        or answer.get("status") != "delivered"
        or answer.get("recipient_did") != seat_did
        or not answer.get("message_id")
        or not answer.get("conversation_id")
    ):
        raise Refused(
            f"the mail to the seat exited {exit_code} with {answer}; expected delivered to {seat_did}"
        )
    return answer["message_id"], answer["conversation_id"]


def answers_in(answer: dict, conversation_id: str, sent_id: str) -> list[dict]:
    return [
        m
        for m in answer.get("messages") or []
        if isinstance(m, dict)
        and m.get("conversation_id") == conversation_id
        and m.get("message_id") != sent_id
    ]


def replied(answer: dict, conversation_id: str, sent_id: str) -> bool:
    """Whether a read holds any other message in the conversation SENT_ID started."""
    return bool(answers_in(answer, conversation_id, sent_id))


def check_replied(
    answer: dict,
    exit_code: int,
    conversation_id: str,
    sent_id: str,
    alias: str,
    seat_did: str,
) -> dict:
    """The person's inbox after the seat's runtime handled their mail: one reply in that conversation, from the
    seat's alias and own key, verified, with a body. The wording is the runtime's and is not judged. The reply."""
    found = answers_in(answer, conversation_id, sent_id)
    if (
        exit_code != 0
        or len(found) != 1
        or found[0].get("from_alias") != alias
        or found[0].get("from_did") != seat_did
        or found[0].get("verification_status") != "verified"
        or not str(found[0].get("body") or "").strip()
    ):
        raise Refused(
            f"the inbox exited {exit_code} with {found or answer}; expected one verified reply from {alias}"
        )
    return found[0]


def stream_connected(state: dict) -> bool:
    """Whether Hermes's gateway_state.json says the standing platform is connected. The adapter marks it
    connected only once its stream reports connected (adapter.py _stream_health); until then it is retrying
    (Hermes gateway/platforms/base.py _mark_connected, gateway/status.py platforms.<platform>.state)."""
    platform = (state.get("platforms") or {}).get("aweb_standing")
    return isinstance(platform, dict) and platform.get("state") == "connected"


def stop_report(text: str) -> dict:
    """stop_gateway's printout as whether the gateway was running when stopped, its exit status if known, and
    the end of its output."""
    head, _, output = text.partition("--- output\n")
    lines = head.split("\n")
    status = lines[1].removeprefix("exit ").strip() if len(lines) > 1 else "none"
    return dict(
        running_at_stop=lines[0].strip() == "running",
        exit=None if status == "none" else int(status),
        output=output,
    )


def check_holds_no_team_key(names: list[str], where: str) -> None:
    """A home on the machine, listed by NAMES, holds no team-keys: the team key stays with the founder."""
    if "team-keys" in names:
        raise Refused(f"{where} holds team-keys: {names}")


def check_registered(result: dict, status: dict, home: str, team_id: str) -> dict:
    """The wake step's result (10-result.json, the guarded `wake register` answer) and the installed client's
    `wake status --home HOME --json`: HOME is registered for the seat's own identity home in TEAM_ID. No broker
    runs beside the seat start, so the one verdict is daemon_not_running, and the row is the store's own
    (aweb wake_status.go, wake_registry.go statusFromStandingStore). The row."""
    seat_home = f"{home}/{SEAT_HOME}"
    if (
        result.get("status") not in {"registered", "already_registered"}
        or result.get("home") != home
        or result.get("identity_home") != seat_home
        or result.get("team_id") != team_id
    ):
        raise Refused(
            f"the wake step answered {result}, not {home} registered for {seat_home} in {team_id}"
        )
    readiness = status.get("readiness") or {}
    rows = [row for row in status.get("instances") or [] if row.get("home") == home]
    if (
        status.get("daemon_running") is not False
        or readiness.get("home") != home
        or readiness.get("code") != "daemon_not_running"
        or status.get("registration_faults")
        or len(rows) != 1
        or rows[0].get("identity_home") != seat_home
        or [
            (r.get("identity_home"), r.get("team_id"))
            for r in rows[0].get("receive_identities") or []
        ]
        != [(seat_home, team_id)]
    ):
        raise Refused(
            f"wake status for {home} is {status}; expected its one registration, for {seat_home} in {team_id}"
        )
    return rows[0]


def check_started(files: dict, admission: dict, binding_id: str, team_id: str) -> None:
    """The seat start's kept results: one for every step; the admit's is the settled admission handed back; the
    certificate step installed exactly that certificate for this binding."""
    missing = [
        f"{i:02d}-result.json"
        for i in range(1, len(STEPS) + 1)
        if f"{i:02d}-result.json" not in files
    ]
    if missing:
        raise Refused(f"the seat start kept no {missing}")
    created = (files["01-result.json"].get("seat") or {}).get("did_key")
    if created != admission.get("member_did_key"):
        raise Refused(
            f"the seat created is {created}, not the admitted {admission.get('member_did_key')}"
        )
    admitted = files["07-result.json"]
    if admitted.get("status") not in SETTLED or admitted.get("admission") != admission:
        raise Refused(f"the admit result is {admitted}, not the admission {admission}")
    fetched = files["08-result.json"]
    if (
        fetched.get("certificate_id") != admission["certificate_id"]
        or fetched.get("binding_id") != binding_id
        or fetched.get("team_id") != team_id
    ):
        raise Refused(
            f"the certificate result is {fetched}, not {admission['certificate_id']} for {binding_id}"
        )


def staged_tree(repo: Path, revision: str, root: Path, team_id: str, home: str) -> dict:
    """Under ROOT (which the container sees), host/ and package/ for a seat deployment in HOME/oats: the package
    at REVISION, the workspace naming it. The package's commit and tree."""
    package = build_package(repo, revision, root / "package")
    write_workspace(
        root / "host",
        f"{home}/oats/host",
        f"{home}/oats/package",
        package["commit"],
        team_id,
    )
    readable(root)
    return package


def readable(root: Path) -> None:
    """ROOT and everything under it readable by every user, directories searchable: the machine user copies it as
    another uid, and the process umask that made it is not known. Owner bits are kept (git objects stay
    read-only); links are left alone."""
    for entry in [root, *root.rglob("*")]:
        mode = entry.lstat().st_mode
        if stat.S_ISLNK(mode):
            continue
        entry.chmod(stat.S_IMODE(mode) | (0o055 if stat.S_ISDIR(mode) else 0o044))
