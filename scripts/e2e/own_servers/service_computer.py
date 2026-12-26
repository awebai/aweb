#!/usr/bin/env python3
"""Walk the ordinary computer: `aweb machine add` where aweb can run in the
background, an agent that a mail wakes, and both again after a restart.

    service_computer.py PAIR OUT

PAIR, OUT, what it needs and what differs from a real server are walk.py's.
PAIR's commit must also be on GitHub: a start fetches the framework from there.
The person's computer is a container that systemd runs, and the person is
logged in on it. A restart stops and starts all of it but the kernel.

The agent runs on Codex: the background service wakes it. Mail reaches an agent
on Claude Code through Claude's own channel, not through the service
(framework/docs/aweb-messaging.md, "How mail reaches the agent"). Codex is a
stand-in that keeps what is typed into it: what an agent answers needs a
signed-in one.
"""

import re
import secrets
import time

from walk import (
    DNS,
    DOMAIN,
    HERE,
    NAME,
    PERSON,
    SUBNET,
    Walk,
    block,
    label,
    main,
    run,
    say,
    section,
)

AGENT, IMAGE = "aweb-agent-1", f"{NAME}-service-person"
RUNTIME = "/run/user/1001"  # the image's node user is 1000
TYPED = "/home/person/typed-into-codex"
STAND_IN = f"""#!/usr/bin/env node
const {{ appendFileSync }} = require('node:fs');
process.stdout.write('SYNTHETIC session ready\\n> ');
process.stdin.setRawMode(true);
process.stdin.on('data', d => {{ appendFileSync('{TYPED}', d); process.stdout.write(d); }});
"""


class ServiceComputer(Walk):
    AS_PERSON = ("-u", "person")
    # What the person would type to unlock their keyring, at each login.
    keyring = secrets.token_hex(16)

    def typed(self, command, step="person: "):
        return self.at_terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}",
            "/home/person/acme", step=step + label(command.split()),
        )  # fmt: skip

    def until(self, what, check, seconds=120):
        """CHECK's answer, once it has one."""
        deadline = time.monotonic() + seconds
        while not (answer := check()):
            if time.monotonic() > deadline:
                raise SystemExit(f"not in {seconds} s: {what}")
            time.sleep(1)
        return answer

    def log_in(self):
        """The person logs in, and stays logged in; nothing of aweb is run."""
        self.until(
            "the computer is up",
            lambda: run("docker", "exec", PERSON, "systemctl", "is-active", "systemd-logind",
                        check=False).strip() == "active",
        )  # fmt: skip
        run("docker", "exec", "-d", PERSON, "su", "-l", "person", "-c", "exec sleep infinity",
            step="the person logs in")  # fmt: skip
        self.until(
            "the person's own service manager runs",
            lambda: self.person("systemctl", "--user", "is-active", "default.target", check=False).strip()
            == "active",
        )  # fmt: skip
        run("docker", "exec", "-i", *self.AS_PERSON, PERSON, "gnome-keyring-daemon", "--unlock",
            "--components=secrets", input=self.keyring)  # fmt: skip

    def computer(self):
        run("docker", "build", "-q", "-t", IMAGE, "-f", HERE / "service_person.Dockerfile", HERE)  # fmt: skip
        run(
            "docker", "run", "-d", "--name", PERSON, "--network", NAME, "--dns", DNS,
            "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
            "-v", f"{self.pair}:/pair:ro",
            "-v", f"{self.out}/ca.pem:/usr/local/share/ca-certificates/walk.crt:ro",
            "-e", f"XDG_RUNTIME_DIR={RUNTIME}", "-e", f"DBUS_SESSION_BUS_ADDRESS=unix:path={RUNTIME}/bus",
            "-e", "PATH=/home/person/aweb:/usr/local/bin:/usr/bin:/bin", IMAGE,
        )  # fmt: skip
        self.log_in()
        run("docker", "exec", PERSON, "/usr/sbin/update-ca-certificates")
        run("docker", "exec", "-i", *self.AS_PERSON, "-w", "/home/person", PERSON, "sh", "-c",
            "umask 022 && mkdir acme && git config --global user.name Walk"
            " && git config --global user.email walk@example.com", step="the person's git")  # fmt: skip
        self.stand_in("codex", STAND_IN)
        self.install_aweb(PERSON)

    def service_pid(self):
        """The background service's process, which systemd runs and aweb's
        own status names; None while it does not run."""
        shown = self.person("aweb", "wake", "service", "status", check=False)
        named = re.search(r"^The wake service is running \(pid (\d+), ", shown, re.M)
        main_pid = self.person(
            "sh", "-c", "systemctl --user list-units --type=service --state=running --plain --no-legend"
            " | awk '/aweb wake broker/ {print $1}' | xargs -r systemctl --user show -p MainPID --value",
            check=False, step="systemd's own word on the service",
        ).strip()  # fmt: skip
        return named[1] if named and named[1] == main_pid else None

    def woken_by_a_mail(self):
        """A new mail to the agent is typed into its session."""
        words = f"walk-{secrets.token_hex(6)}"
        self.typed(
            f"aweb mail send --team main:{DOMAIN} --to {AGENT} --subject {words} --body 'Are you there?'"
        )
        self.until(
            f"the mail {words} in the agent's session",
            lambda: (
                words
                in self.person(
                    "cat", TYPED, check=False, quiet="what was typed into it"
                )
            ),
        )

    def walk(self):
        self.certificates()
        run("docker", "network", "create", "--subnet", SUBNET, NAME)
        self.names()
        section("The servers, as the own-servers guide starts them")
        self.guide("cat > .env")
        self.guide("docker compose up --build -d")
        section("The person's computer, and their organization")
        self.computer()
        self.healthy()
        self.vouches()
        self.own_organization(self.typed)

        section("aweb machine add")
        added = self.typed(block("aweb machine add", "own-domain-install.md").strip())
        assert (
            "This machine is added: the agents it runs answer to you."
            " aweb runs in the background on it, so mail reaches your agents." in added
        ), added
        before = self.until("the service runs", self.service_pid)

        section("An agent, and a mail to it")
        started = self.typed("aweb spawn aweb-agent --harness codex")
        assert f"{AGENT} is running." in started, started
        # A server that has just begun to follow its registry says "Retry
        # shortly" for its first seconds.
        self.until(
            "the server answers the agent",
            lambda: '"messages"' in self.person(
                "sh", "-c", 'aweb --identity-home "$(find ~/acme -type d -name .aweb-standing-seat)" mail inbox --json',
                check=False, step="the agent's aweb mail inbox"),
        )  # fmt: skip
        self.woken_by_a_mail()

        section("The computer is restarted, and the person logs in")
        booted = self.person("cat", "/proc/1/stat").split()[21]
        run("docker", "restart", PERSON)
        self.log_in()
        assert self.person("cat", "/proc/1/stat").split()[21] != booted
        # Nobody runs a command of aweb's to start it.
        after = self.until("the service runs again by itself", self.service_pid)
        say(f"the service was process {before} and is {after}")
        self.typed(f"aweb start {AGENT}")
        self.woken_by_a_mail()
        say("\nWALKED")


if __name__ == "__main__":
    main(ServiceComputer)
