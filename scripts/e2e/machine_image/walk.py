#!/usr/bin/env python3
"""Walk docs/machine-install.md on a bare Ubuntu server: its commands, read from the guide itself.

    walk.py [--boot-only] IMAGE OUT

IMAGE is Ubuntu's own 24.04 server cloud image, the file IMAGE_URL names; the
walk refuses any other bytes. OUT, which must not exist, gets the server's
serial log, every command's output and cleanup.json. It needs KVM (no
emulation: a slow server proves nothing about a real one), qemu-system-x86_64,
qemu-img, ssh and ssh-keygen, 4 GiB of memory and 12 GiB of disk under OUT. The
server reaches Ubuntu's archive, nodejs.org, GitHub and downloads.claude.ai.

The server is that image, untouched, booted on a throwaway disk, and the person
is its `ubuntu` user over SSH, who has sudo as on any cloud server. What
differs from a real server: it is a virtual machine on this one, and its
network is QEMU's. The walk stops where the guide does, before
`aweb machine add`.

--boot-only is the control for a new place to run: it boots the server, shows
that it runs under KVM and reaches the hosts, restarts it, and cleans up.
"""

import hashlib
import http.server
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GUIDE = (ROOT / "docs" / "machine-install.md").read_text()
SCRIPT = (ROOT / "scripts" / "aweb-machine.sh").read_bytes()

# https://cloud-images.ubuntu.com/releases/24.04/release-20261213/SHA256SUMS
IMAGE_URL = "https://cloud-images.ubuntu.com/releases/24.04/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img"
IMAGE_SHA256 = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"

HARNESSES = ("claude", "codex", "pi", "opencode")
# opencode alone, without the background service it would otherwise leave running for the user.
STARTS = {"opencode": "opencode --standalone"}
# A root shell's start for one command of another maker's, as agent: nothing of the walk's
# environment, and a home that is new and empty each time, so no run leaves anything to the next.
ALONE = (
    'home=$(runuser -u agent -- mktemp -d) && cd "$home" && alone() { runuser -u agent -- env -i HOME="$home" '
    'TERM=xterm-256color PATH=/home/agent/.local/bin:/usr/local/bin:/usr/bin:/bin "$@"; }; '
)
# How long each harness runs before the walk looks at what it did to itself.
START_SECONDS = 45
REACHES = (
    "http://archive.ubuntu.com/ubuntu/dists/noble/InRelease",
    "https://nodejs.org/dist/index.json",
    "https://github.com/awebai/aweb",
    "https://raw.githubusercontent.com/awebai/aweb/main/LICENSE",
    "https://downloads.claude.ai/claude-code-releases/stable",
)
# What the script may change, and nothing else of the server: Ubuntu's own
# unattended upgrades may install packages while the walk runs.
STATE = r"""
getent passwd agent || echo "no agent user"
for path in /opt/aweb-machine /usr/local/bin /var/lib/systemd/linger /home/agent/.local/bin \
    /home/agent/.local/share/aweb /home/agent/.config/systemd/user; do
  echo "== $path"
  if [ -e "$path" ]; then find "$path" -maxdepth 2 -printf '%M %u %s %T@ %p %l\n' | sort -k5; else echo absent; fi
done
echo "== /etc/claude-code"; find /etc/claude-code -printf '%M %u %s %T@ %p\n' 2>/dev/null | sort -k5 || true
echo "== /home/agent/.bashrc"; sha256sum /home/agent/.bashrc 2>/dev/null || echo absent
echo "== /etc/apt/apt.conf.d"; ls /etc/apt/apt.conf.d
echo "== /var/tmp"; ls /var/tmp | grep aweb-machine || echo "no download left"
apt-config dump | grep -E '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) ' || echo "no periodic updates"
"""


def say(text):
    print(text, flush=True)


def block(containing):
    """The guide's one command block that contains a text, as scripts/e2e/own_servers/walk.py reads its guide."""
    blocks = re.findall(r"```sh\n(.*?)```", GUIDE, re.S)
    found = [b for b in blocks if containing in b]
    assert len(found) == 1, (containing, found)
    return found[0]


def pin(name):
    """NAME=value in the script, as its pins are written."""
    return re.findall(rf"^{name}=(\S+)$", SCRIPT.decode(), re.M)[0]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Walk:
    def __init__(self, image, out):
        self.image, self.out = image, out
        self.port, self.qemu, self.seed = free_port(), None, None
        self.disk = out / "disk.qcow2"
        self.step = 0

    # -- the server

    def keys(self):
        for name in ("person", "host"):
            subprocess.run(
                [
                    "ssh-keygen",
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    name,
                    "-f",
                    self.out / name,
                ],
                check=True,
            )
        host = (self.out / "host.pub").read_text().split()
        (self.out / "known_hosts").write_text(
            f"[127.0.0.1]:{self.port} {host[0]} {host[1]}\n"
        )
        seed = self.out / "seed"
        seed.mkdir()
        (seed / "meta-data").write_text(
            "instance-id: machine-image-walk\nlocal-hostname: machine\n"
        )
        (seed / "vendor-data").write_text("")
        # The person's key for the image's own user, and a host key the walk
        # knows before it connects, so it never accepts one on first contact.
        (seed / "user-data").write_text(
            "#cloud-config\n"
            + json.dumps(
                {
                    "ssh_authorized_keys": [
                        (self.out / "person.pub").read_text().strip()
                    ],
                    "ssh_keys": {
                        "ed25519_private": (self.out / "host").read_text(),
                        "ed25519_public": (self.out / "host.pub").read_text().strip(),
                    },
                }
            )
            + "\n"
        )

    def boot(self):
        """The image on a throwaway disk. cloud-init reads its seed from this
        process, at the address QEMU gives the host (cloud-init's NoCloud,
        `ds=nocloud;s=URL` in the SMBIOS serial number)."""
        self.keys()
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                self.image,
                self.disk,
                "20G",
            ],
            check=True,
        )
        handler = partial(
            http.server.SimpleHTTPRequestHandler, directory=str(self.out / "seed")
        )
        self.seed = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.seed.serve_forever, daemon=True).start()
        argv = [
            "qemu-system-x86_64", "-enable-kvm", "-machine", "q35", "-cpu", "host", "-smp", "2", "-m", "4096",
            "-display", "none", "-monitor", "none", "-serial", f"file:{self.out}/serial.log",
            "-drive", f"file={self.disk},format=qcow2,if=virtio",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.port}-:22",
            "-device", "virtio-net-pci,netdev=net0",
            "-smbios", f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{self.seed.server_address[1]}/",
        ]  # fmt: skip
        say("+ " + " ".join(argv))
        self.qemu = subprocess.Popen(argv, stdin=subprocess.DEVNULL)
        say(f"the server is QEMU pid {self.qemu.pid}; its SSH is 127.0.0.1:{self.port}")
        self.connected()
        say(self.person("cloud-init status --wait --long || true"))
        virt = self.person("systemd-detect-virt").strip()
        assert virt == "kvm", f"the server runs under {virt!r}, not KVM"

    def ssh(self, command, timeout, user="ubuntu"):
        return subprocess.run(
            [
                "ssh", "-i", self.out / "person", "-p", str(self.port), "-o", f"UserKnownHostsFile={self.out}/known_hosts",
                "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=15", f"{user}@127.0.0.1", command,
            ],
            text=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
        )  # fmt: skip

    def connected(self, minutes=5):
        """Until the server answers SSH with the host key the walk gave it."""
        deadline = time.monotonic() + minutes * 60
        while True:
            if self.qemu is None or self.qemu.poll() is not None:
                raise SystemExit("QEMU is not running")
            try:
                answer = self.ssh("true", 15)
            except subprocess.TimeoutExpired:
                answer = None
            if answer is not None and answer.returncode == 0:
                return
            if time.monotonic() > deadline:
                raise SystemExit(
                    f"the server did not answer SSH: {answer.stderr if answer else 'no answer in 15 s'}"
                )
            time.sleep(2)

    def attempt(self, script, minutes=5, user="ubuntu"):
        """Give sshd a text as a person does (`ssh server 'text'`), so the person's own shell runs it:
        its exit, what it printed and what it complained of, each kept apart in OUT."""
        self.step += 1
        say(f"{user}$ {script.strip()[:400]}")
        done = self.ssh(script, minutes * 60, user)
        (self.out / f"{self.step:02d}.txt").write_text(
            f"{user}$ {script}\nexit {done.returncode}\n-- stdout\n{done.stdout}-- stderr\n{done.stderr}"
        )
        say(done.stdout[-3000:])
        if done.stderr:
            say("stderr: " + done.stderr[-3000:])
        return done.returncode, done.stdout, done.stderr

    def person(self, script, minutes=5):
        """What a text given to the person's shell printed. It must succeed."""
        code, output, _ = self.attempt(script, minutes)
        if code:
            raise SystemExit(f"exit {code}: {script[:200]}")
        return output

    def root(self, script):
        """The walk's own looking, as root, stopping at the first thing that fails."""
        # From /, which agent can stand in: the person's own home is closed to it.
        return self.person("sudo bash -c " + shlex.quote("set -eu\ncd /\n" + script))

    def restart(self):
        before = self.person("cat /proc/sys/kernel/random/boot_id")
        self.attempt("sudo systemctl reboot")
        deadline = time.monotonic() + 300
        while True:
            self.connected()
            if self.ssh("cat /proc/sys/kernel/random/boot_id", 15).stdout != before:
                return
            if time.monotonic() > deadline:
                raise SystemExit("the server did not restart")
            time.sleep(2)

    def reaches(self):
        for url in REACHES:
            self.person(f"curl -fsS -m 30 -o /dev/null {url}")

    # -- the guide

    def walk(self):
        install = block("raw.githubusercontent.com")
        download, run = install.rsplit("&&", 1)
        assert run.strip() == "sudo bash aweb-machine.sh", run
        say("\n== A bare server")
        self.boot()
        self.reaches()
        bare = self.root(STATE)
        assert "no agent user" in bare and "/opt/aweb-machine\nabsent" in bare, (
            "the image is not bare"
        )

        say(
            "\n== A download that is not the pinned one: the script stops, and installs nothing"
        )
        self.person(download)
        fetched = self.person("sha256sum aweb-machine.sh").split()[0]
        assert fetched == hashlib.sha256(SCRIPT).hexdigest(), (
            "the guide pins another script than this checkout's: walk the commit the guide pins"
        )
        # The last file the script checks, so every other one was downloaded
        # and found good when it stops.
        digest = pin("OPENCODE_SHA256_x64")
        wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
        self.person(
            f"sed 's/{digest}/{wrong}/' aweb-machine.sh > wrong-pin.sh && ! cmp -s aweb-machine.sh wrong-pin.sh"
        )
        code, _, refused = self.attempt("sudo bash wrong-pin.sh", minutes=30)
        assert code != 0, "the script installed a file that does not match its pin"
        assert (
            "opencode" in refused and "does not match its pinned checksum" in refused
        ), refused
        assert "nothing was installed or changed" in refused, refused
        assert self.root(STATE) == bare, (
            "the script changed the server before it stopped"
        )

        say("\n== 1. Run the script")
        first = self.person(install, minutes=30)
        assert "nothing to change" not in first, first
        assert "aweb auth login EMAIL" in first and "aweb machine add" in first, first
        say("\n== 2. Check it")
        # The guide's check finds the commands as agent's login shell does. The walk then runs each
        # one alone, since four of them are other makers' programs that can reach their services.
        commands = re.fullmatch(
            r"sudo -iu agent sh -c '(.*)'\n", block("sudo -iu agent")
        )[1].split(" && ")
        names = [command.split()[0] for command in commands]
        assert names == ["aweb", *HARNESSES], names
        found = self.person(
            "sudo -iu agent sh -c '"
            + " && ".join(f"command -v {name}" for name in names)
            + "'"
        ).split()
        assert found == [
            "/home/agent/.local/bin/aweb",
            *(f"/usr/local/bin/{name}" for name in HARNESSES),
        ], found
        self.versions(commands)
        self.installed()
        self.started()
        self.versions(commands)

        say("\n== The script again: it changes nothing, and says so")
        state = self.root(STATE)
        second = self.person(run, minutes=30)
        assert "nothing to change" in second, second
        assert self.root(STATE) == state, "the second run changed the server"

        say(
            "\n== A command given to SSH as agent, as someone with a key of their own would"
        )
        # The key is the walk's, put there now: the script gives agent no key.
        self.root(
            "install -d -m 700 -o agent -g agent /home/agent/.ssh && install -m 600 -o agent -g agent "
            "/home/ubuntu/.ssh/authorized_keys /home/agent/.ssh/authorized_keys"
        )
        code, found, complaint = self.attempt(
            "command -v aweb && "
            + " && ".join(f"command -v {name}" for name in HARNESSES)
            + " && aweb version",
            user="agent",
        )
        assert code == 0, (
            f"`ssh agent@server aweb ...` does not find its commands: {complaint}"
        )
        assert found.split()[:5] == [
            "/home/agent/.local/bin/aweb",
            *(f"/usr/local/bin/{name}" for name in HARNESSES),
        ], found
        assert pin("AWEB_VERSION") in found, found

        say("\n== A restart, with nobody logged in as agent")
        self.restart()
        # The wake service is `aweb machine add`'s to start, with a person signed in. What the script
        # owes it is this: agent's own systemd runs from boot, with no session of agent's.
        self.root(
            'unit="user@$(id -u agent).service"; for i in $(seq 90); do '
            'systemctl is-active --quiet "$unit" && break; sleep 2; done; systemctl is-active "$unit"'
        )
        sessions = self.root("loginctl list-sessions --no-legend")
        assert "agent" not in sessions, sessions
        say("\nWALKED")

    def installed(self):
        """What the guide promises of the server, beyond the versions."""
        self.root("! runuser -u agent -- sudo -n true 2>/dev/null")
        assert "Linger=yes" in self.root("loginctl show-user agent --property=Linger")
        assert f"v{pin('NODE_VERSION')}" in self.root(
            "runuser -u agent -- node --version"
        )
        self.root("runuser -u agent -- git --version && runuser -u agent -- tmux -V")
        periodic = self.root("apt-config dump | grep '^APT::Periodic::'")
        for name in ("Update-Package-Lists", "Unattended-Upgrade"):
            assert f'APT::Periodic::{name} "1";' in periodic, periodic
        self.root("systemctl is-enabled apt-daily.timer apt-daily-upgrade.timer")
        self.root(
            "dpkg-query -W -f='${Status}\n' unattended-upgrades | grep -qx 'install ok installed'"
        )
        # Nobody has signed in, so there is no wake service yet: `aweb machine add` starts it.
        self.root(
            "! test -e /home/agent/.config/systemd/user/ai.aweb.standing-wake.service && ! pgrep -u agent -x aweb"
        )
        policy = json.loads(
            self.root("cat /etc/claude-code/managed-settings.d/aweb-machine.json")
        )
        assert policy == {"env": {"DISABLE_AUTOUPDATER": "1"}}, policy

    def versions(self, commands):
        for command in commands:
            version = pin(f"{command.split()[0].upper()}_VERSION")
            assert version in self.root(ALONE + f"alone {command}"), (
                f"`{command}` does not print {version}"
            )

    def started(self):
        """Each harness, started with no login and left running a while, has put no copy of itself
        in its home. It gets a terminal and no input."""
        for name in HARNESSES:
            self.root(
                ALONE
                + f"(sleep {START_SECONDS + 5} | alone script -qec 'timeout {START_SECONDS} {STARTS.get(name, name)}' "
                "/dev/null >/dev/null 2>&1 || true); "
                "echo 'what it wrote in its home:'; find \"$home\" -maxdepth 4 | head -60; "
                f'[ -z "$(find "$home" -name {name} ! -type d)" ]'
            )

    # -- the end

    def remove(self):
        """Stop the server and its seed, delete its disk, and read all three back."""
        pid = self.qemu.pid if self.qemu else None
        if self.qemu and self.qemu.poll() is None:
            self.qemu.terminate()
            try:
                self.qemu.wait(30)
            except subprocess.TimeoutExpired:
                self.qemu.kill()
                self.qemu.wait()
        seed = self.seed.server_address[1] if self.seed else None
        if self.seed:
            self.seed.shutdown()
            self.seed.server_close()
        self.disk.unlink(missing_ok=True)
        for name in ("person", "host"):
            (self.out / name).unlink(missing_ok=True)

        def listens(port):
            with socket.socket() as s:
                return port is not None and s.connect_ex(("127.0.0.1", port)) == 0

        cleanup = {
            "qemu_pid": pid,
            "qemu_exited": self.qemu is None or self.qemu.poll() is not None,
            "ssh_port": self.port,
            "ssh_port_closed": not listens(self.port),
            "seed_port": seed,
            "seed_port_closed": not listens(seed),
            "disk": str(self.disk),
            "disk_removed": not self.disk.exists(),
        }
        (self.out / "cleanup.json").write_text(json.dumps(cleanup, indent=1) + "\n")
        say(json.dumps(cleanup, indent=1))
        if not all(
            v
            for k, v in cleanup.items()
            if k.endswith(("_exited", "_closed", "_removed"))
        ):
            raise SystemExit("the walk left something behind")


def main():
    argv = sys.argv[1:]
    boot_only = argv[:1] == ["--boot-only"]
    image, out = (Path(a).resolve() for a in argv[boot_only:])
    for tool in ("qemu-system-x86_64", "qemu-img", "ssh", "ssh-keygen"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} is not installed")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SystemExit("/dev/kvm cannot be opened: the walk runs under KVM only")
    with image.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != IMAGE_SHA256:
        raise SystemExit(f"{image} is not {IMAGE_URL}: its sha256 is {digest}")
    out.mkdir()
    walk = Walk(image, out)
    try:
        if boot_only:
            walk.boot()
            walk.reaches()
            walk.restart()
            say("\nBOOTED")
        else:
            walk.walk()
    finally:
        walk.remove()


if __name__ == "__main__":
    main()
