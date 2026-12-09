"""SSH execution of unchanged source bytes on one disposable host."""

import hashlib
import json
import shlex
import subprocess
import tarfile
import time
from pathlib import Path

from . import local_budget
from .admission import validate_command
from .backend import PREFIX
from .errors import Infrastructure, Refused
from .evidence import collect_archive
from .supervisor import GRACE, SSH_GRACE, TIMEOUT_KILL_GRACE
from .transport import Transport

Q = shlex.quote
REMOTE = "/opt/vm-gate"
LOGS = "/var/log/vm-gate"
HOST_PATH = "/usr/local/go/bin:/opt/uv:/opt/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class Executor:
    def __init__(self, config, directory, source, command, provider):
        self.config = config
        self.directory = Path(directory)
        self.source = source
        self.command = command
        self.provider = provider
        self.transport = None
        self.deadline = None
        self.verify_host = True

    def remaining(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Infrastructure("remote phase deadline exhausted")
        return left

    def run(self, command, name, check=True):
        result = self.transport.run(command, timeout=self.remaining(), check=False)
        (self.directory / (name + ".stdout")).write_text(result.stdout)
        (self.directory / (name + ".stderr")).write_text(result.stderr)
        (self.directory / (name + ".exit")).write_text(str(result.returncode) + "\n")
        if check and result.returncode:
            raise Infrastructure(f"remote {name} failed (exit {result.returncode})")
        return result

    def env(self, root=False):
        home = "/root" if root else "/home/gateuser"
        project = self.config.get("compose_project")
        compose = "COMPOSE_PROJECT_NAME=" + Q(project) + " " if project else ""
        return f"env -i {compose}HOME={home} PATH={HOST_PATH} GOTOOLCHAIN=local PYTHONPATH={REMOTE}/operator "

    def launch_owner(self):
        """Who owns the launch script and the log directory its completion records go to."""
        return "gateuser"

    def logs_mode(self):
        return "-m 0750"

    def runner_cwd(self):
        """Where the gate's supervisor starts: Python loads its modules from here first."""
        return f"{REMOTE}/source"

    def runner_prefix(self):
        """Who runs the gate: the gate user, UID 1000, with the gate's environment."""
        return "runuser -u gateuser -- " + self.env()

    def host_check(self, root=False):
        return (
            self.env(root)
            + f"python3 -m vm_gate.host_contract {REMOTE}/source {REMOTE}/source.json {REMOTE}/expected-host.json"
        )

    def upload(self, source, target, *, owner="root:root", mode="0600"):
        """Root transfers always finish with explicit ownership and mode."""
        self.transport.copy(source, target, timeout=self.remaining())
        self.run(
            f"chown {Q(owner)} {Q(str(target))} && chmod {Q(mode)} {Q(str(target))}",
            "upload-" + Path(target).name,
        )

    def directories_program(self):
        return f"""set -e
umask 022
id gateuser >/dev/null 2>&1 || useradd --uid 1000 --create-home --shell /bin/bash --groups docker gateuser
usermod -aG docker gateuser
test "$(id -u gateuser)" = 1000
install -d -m 0755 -o root -g root {REMOTE}
install -d {self.logs_mode()} -o {self.launch_owner()} -g {self.launch_owner()} {LOGS}
install -d -m 0755 -o root -g root {REMOTE}/operator
"""

    def bootstrap_program(self, bundle_hash):
        ledger = Q(self.config["ledger"])
        parent = Q(str(Path(self.config["ledger"]).parent))
        return f"""set -euo pipefail
umask 022
cd {REMOTE}
test "$(sha256sum source.bundle | cut -d' ' -f1)" = {bundle_hash}
tar -xzf operator.tar.gz -C operator
find operator -type d -exec chmod 0755 {{}} +
find operator -type f -exec chmod 0644 {{}} +
git init --bare origin
git --git-dir=origin fetch source.bundle '+refs/*:refs/*'
git --git-dir=origin update-ref refs/heads/main {self.source["frozen_main"]}
git --git-dir=origin symbolic-ref HEAD refs/heads/main
git clone origin source
git -C source checkout --detach {self.source["sha"]}
install -d -m 0700 -o gateuser -g gateuser {parent} {parent}/gate-locks {parent}/gate-logs
install -m 0600 -o gateuser -g gateuser ledger-before.tsv {ledger}
tar -xzf ledger-logs-before.tar.gz -C {parent}
chown -R gateuser:gateuser {parent}/gate-logs origin source
chmod -R u+rwX,go-rwx {parent}/gate-logs

"""

    def focused_shell(self):
        return "bash -c " + Q(self.command)

    def launch_program(self):
        return f"""#!/bin/bash
set -euo pipefail
cd {REMOTE}/source
test "$(id -u)" = 1000
{self.host_check()}
id > {LOGS}/identity.txt
date -u +%FT%TZ > {LOGS}/gate-start
set +e
{self.focused_shell()} > {LOGS}/gate-output.log 2>&1
status=$?
set -e
printf '%s\\n' "$status" > {LOGS}/gate-exit
date -u +%FT%TZ > {LOGS}/gate-end
git status --porcelain --untracked-files=all > {LOGS}/source-after
exit "$status"
"""

    def preflight(self):
        validate_command(self.directories_program())
        validate_command(self.bootstrap_program("0" * 64))
        script = self.launch_program()
        validate_command(script)
        (self.directory / "launch.sh").write_text(script)

    def connect(self, server):
        while True:
            info = self.provider.read("server_info", server["id"])
            if info.get("labels", {}).get(PREFIX + "run") != server["run_id"]:
                raise Infrastructure("SSH server label identity mismatch")
            address = ((info.get("public_net") or {}).get("ipv4") or {}).get("ip")
            if address:
                self.transport = Transport(self.directory, address, server["id"])
                try:
                    result = self.transport.run(
                        "true", timeout=min(10, self.remaining()), check=False
                    )
                    if result.returncode == 0:
                        break
                except Infrastructure:
                    pass  # Bounded, idempotent readiness probe; never a create retry.
            time.sleep(min(2, self.remaining()))

    def prepare(self, server, timeout):
        self.deadline = time.monotonic() + timeout
        if self.transport is None:
            self.connect(server)
        negative = self.transport.prove_mismatch(timeout=min(10, self.remaining()))
        (self.directory / "ssh-host-key-negative.stderr").write_text(negative.stderr)
        (self.directory / "ssh-host-key-negative.stdout").write_text(negative.stdout)
        self.run("bash -c " + Q(self.directories_program()), "directories")
        expected = self.directory / "expected-host.json"
        expected.write_text(json.dumps(self.config["manifest"], indent=2) + "\n")
        operator = self.directory / "operator.tar.gz"
        with tarfile.open(operator, "w:gz") as t:
            for path in Path(__file__).parent.rglob("*"):
                if path.suffix in {".py", ".sql"}:
                    t.add(
                        path,
                        arcname="vm_gate/"
                        + str(path.relative_to(Path(__file__).parent)),
                    )
        for path, target in [
            (Path(self.source["bundle"]), "source.bundle"),
            (self.directory / "source.json", "source.json"),
            (expected, "expected-host.json"),
            (operator, "operator.tar.gz"),
            (self.directory / "ledger-before.tsv", "ledger-before.tsv"),
            (self.directory / "ledger-logs-before.tar.gz", "ledger-logs-before.tar.gz"),
            (self.directory / "launch.sh", "launch.sh"),
        ]:
            owner = (
                f"{self.launch_owner()}:{self.launch_owner()}"
                if target == "launch.sh"
                else "gateuser:gateuser"
                if target in {"source.json", "expected-host.json"}
                else "root:root"
            )
            self.upload(
                path,
                REMOTE + "/" + target,
                owner=owner,
                mode="0700" if target == "launch.sh" else "0600",
            )
        bundle_hash = hashlib.sha256(
            Path(self.source["bundle"]).read_bytes()
        ).hexdigest()
        self.run("bash -c " + Q(self.bootstrap_program(bundle_hash)), "source-prepare")
        self.run(
            f"nohup python3 {REMOTE}/operator/vm_gate/daemon_journal.py follow "
            f">{REMOTE}/daemon-journal-collector.log 2>&1 </dev/null &",
            "daemon-journal-start",
        )
        negative = self.run(self.host_check(root=True), "uid0-negative", check=False)
        if negative.returncode != 78 or "UID 0 refused" not in negative.stderr:
            raise Infrastructure("UID 0 admission negative control failed")
        if self.verify_host:
            result = self.run(
                f"cd {REMOTE}/source && setsid --wait nohup runuser -u gateuser -- "
                + self.host_check(),
                "host-contract",
                check=False,
            )
            if result.returncode == 78:
                raise Refused(result.stderr.strip())
            if result.returncode:
                raise Infrastructure("remote host contract failed")

    def observe_host_metrics(self, phase):
        """Telemetry has its own short budget and cannot replace required evidence."""
        name = "host-metrics-" + phase
        observation = {"status": "unavailable"}
        try:
            result = self.transport.run(
                f"timeout --signal=TERM --kill-after=1s 3s python3 "
                f"{REMOTE}/operator/vm_gate/host_metrics.py {LOGS}/{name}.json",
                timeout=min(5, self.remaining()),
                check=False,
            )
            observation.update(
                status="collected" if result.returncode == 0 else "failed",
                returncode=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
            )
        except (Infrastructure, OSError, subprocess.SubprocessError) as error:
            observation.update(error=type(error).__name__, message=str(error))
        try:
            (self.directory / (name + "-observation.json")).write_text(
                json.dumps(observation, indent=2) + "\n"
            )
        except OSError:
            pass  # An unwritable telemetry sidecar cannot suppress the primary archive.

    def observe_machine_diagnostics(self, *, phase: str) -> None:
        """Collect before provider teardown; failure never masks the primary result."""
        name = "machine-diagnostics-" + phase
        observation = {
            "status": "unavailable",
            "source": self.source["sha"],
            "run_id": self.directory.name,
        }
        try:
            timeout = min(14, self.remaining())
            observation["transport_timeout_seconds"] = timeout
            command = (
                "timeout --signal=TERM --kill-after=1s 12s python3 "
                + REMOTE
                + "/operator/vm_gate/failure_diagnostics.py"
                + " --source "
                + Q(self.source["sha"])
                + " --run-id "
                + Q(self.directory.name)
                + " --phase "
                + Q(phase)
                + " --output "
                + Q(LOGS + "/" + name + ".json")
            )
            result = self.transport.run(command, timeout=timeout, check=False)
            observation.update(
                status="collected" if result.returncode == 0 else "failed",
                returncode=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
            )
        except (Infrastructure, OSError, subprocess.SubprocessError) as error:
            observation.update(error=type(error).__name__, message=str(error))
        try:
            (self.directory / (name + "-observation.json")).write_text(
                json.dumps(observation, indent=2) + "\n"
            )
        except OSError:
            pass  # Diagnostics must not prevent the primary archive or exact-ID cleanup.

    def execute(self, server, timeout):
        self.deadline = time.monotonic() + timeout + SSH_GRACE
        self.observe_host_metrics("before")
        self.observe_machine_diagnostics(phase="before")
        self.run(
            f"nohup python3 {REMOTE}/operator/vm_gate/memory.py {LOGS}/memory.jsonl >{LOGS}/sampler.log 2>&1 </dev/null & echo $! >{LOGS}/sampler.pid",
            "sampler-start",
        )
        ledger = Q(self.config["ledger"])
        logs = Q(str(Path(self.config["ledger"]).parent / "gate-logs"))
        command = (
            f"cd {self.runner_cwd()} && setsid --wait nohup "
            + self.runner_prefix()
            + f"AWEB_GATE_LEDGER={ledger} AWEB_GATE_LOG_DIR={logs} GATE_OWNER={Q(self.config['owner'])} "
            + f"timeout --signal=TERM --kill-after={TIMEOUT_KILL_GRACE}s {timeout} "
            + f"python3 -m vm_gate.supervisor run {LOGS} {GRACE} bash {REMOTE}/launch.sh "
            + f">{LOGS}/execution-command.log 2>&1"
        )
        result = self.run(command, "execution", check=False)
        if result.returncode != 0:
            self.observe_machine_diagnostics(phase="failure")
        if result.returncode == 255:
            raise Infrastructure("SSH connection lost during gate")
        receipt = self.run(f"cat {LOGS}/gate-exit", "gate-exit", check=False)
        if receipt.returncode or not receipt.stdout.strip().isdigit():
            raise Infrastructure(
                "gate timed out or stopped without its completed exit receipt"
            )
        completed = self.run(
            f"cat {LOGS}/supervisor-receipt.json", "supervisor-receipt", check=False
        )
        try:
            observation = json.loads(completed.stdout)
        except ValueError:
            raise Infrastructure("missing supervisor completion receipt") from None
        if (
            completed.returncode
            or not isinstance(observation, dict)
            or observation.get("raw_exit") != int(receipt.stdout.strip())
            or type(observation.get("grace_expired")) is not bool
        ):
            raise Infrastructure("inconsistent supervisor completion receipt")
        if observation.get("interrupted") and observation.get("finalized") is not True:
            raise Infrastructure(
                "gate interrupted without verified cleanup; partial evidence retained"
            )
        if observation["grace_expired"]:
            raise Infrastructure(
                "gate finalization exceeded grace; partial evidence retained"
            )
        return int(receipt.stdout.strip())

    def stop(self, server, timeout):
        """Bound the owned remote stop independently of subsequent evidence pull."""
        self.deadline = time.monotonic() + timeout
        result = self.run(
            self.env(root=True)
            + f"python3 -m vm_gate.supervisor stop {LOGS} {max(0.1, timeout - 2)}",
            "operator-stop",
            check=False,
        )
        if result.returncode:
            raise Infrastructure("remote stop did not report; collect partial evidence")
        return json.loads(result.stdout)

    def collect(self, server, timeout):
        self.deadline = time.monotonic() + timeout
        self.observe_machine_diagnostics(phase="after")
        self.observe_host_metrics("after")
        self.run(
            f'if test -f {LOGS}/sampler.pid; then kill -TERM "$(cat {LOGS}/sampler.pid)"; fi; docker ps -a --no-trunc >{LOGS}/docker-after.txt; docker network ls >{LOGS}/networks-after.txt; docker volume ls >{LOGS}/volumes-after.txt',
            "after-state",
            check=False,
        )
        # A failed final read leaves the previously spooled journal available.
        self.run(
            f"python3 {REMOTE}/operator/vm_gate/daemon_journal.py finish",
            "daemon-journal-finish",
            check=False,
        )
        ledger = self.config["ledger"]
        pack = f"""import tarfile,glob,shutil
from pathlib import Path
ledger=Path({ledger!r})
if ledger.exists():shutil.copyfile(ledger,{LOGS + "/ledger-after.tsv"!r})
logs=ledger.parent/'gate-logs'
if logs.exists():shutil.copytree(logs,{LOGS + "/ledger-gate-logs"!r},dirs_exist_ok=True)
paths=[{LOGS!r}]+glob.glob('/tmp/aweb-candidate-gate-*')+glob.glob('/tmp/ac-candidate-gate-*')+glob.glob('/tmp/aweb-cloud-gate-*')+glob.glob('/tmp/aweb-ledger-evidence.*')
with tarfile.open({REMOTE + "/evidence.tar.gz"!r},'w:gz') as t:
 for path in paths:t.add(path,arcname=path.lstrip('/'))
 spool=Path({REMOTE!r})/'daemon-journal'
 for name in ('daemon.log','errors.log','checkpoint.json'):
  if (spool/name).is_file():t.add(spool/name,arcname='var/log/vm-gate/daemon-journal/'+name)

"""
        self.run("python3 -c " + Q(pack), "evidence-pack")
        archive = self.directory / "evidence.tar.gz"
        guard = local_budget.active()
        if guard is None:
            self.transport.copy(
                REMOTE + "/evidence.tar.gz",
                archive,
                timeout=self.remaining(),
                download=True,
            )
        else:
            # A bounded run: the archive's size must fit before it is fetched, and the fetch is counted.
            guard.check()
            size = int(
                self.run(
                    f"stat -c %s {REMOTE}/evidence.tar.gz", "evidence-size"
                ).stdout.split()[0]
            )
            guard.require(size, 1, "the evidence archive")
            self.transport.stream_download(
                REMOTE + "/evidence.tar.gz",
                archive,
                limit=size,
                guard=guard,
                timeout=self.remaining(),
            )
        expected = self.run(
            f"sha256sum {REMOTE}/evidence.tar.gz", "evidence-hash"
        ).stdout.split()[0]
        if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
            raise Infrastructure("local evidence archive hash differs from VM")
        result = collect_archive(
            archive, self.source["sha"], self.directory / "evidence", guard=guard
        )
        result["archive_sha256"] = expected
        return result
