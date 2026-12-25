#!/usr/bin/env python3
"""Walk docs/own-domain-install.md, "If you lose this computer": its commands,
read from the guide itself.

    lost_computer.py PAIR OUT

PAIR, OUT, what it needs and what differs from a real server are walk.py's.
The organization is made as docs/own-servers-install.md's step 4 says, so its
keys are on the founder's computer. That computer is lost, and a second one
gets the copy of the keys and nothing else.

Claude Code is a stand-in that only stays running: what an agent answers needs
a signed-in one. Neither computer has a service manager, so aweb runs in the
background by the command that machine add prints; that it installs its service
under a real one is .github/workflows/wake-service.yml's.
"""

import re
import time

from walk import (
    BOB,
    DOMAIN,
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

OWN, SERVERS = "own-domain-install.md", "own-servers-install.md"
AGENT = "aweb-agent-1"
STAND_IN = """#!/bin/sh
case "$1" in --version) echo "2.1.300 (Claude Code)"; exit 0;; esac
exec sleep infinity
"""


class LostComputer(Walk):
    def typed(self, who, command, at="/home/person/acme"):
        return self.at_terminal(
            f"export PATH=$HOME/stand-in:$HOME/aweb:$PATH; {command}", at, who=who,
            step=("lost: " if who == PERSON else "new: ") + label(command.split()),
        )  # fmt: skip

    def computer(self, who):
        self.start_person(who)
        run("docker", "exec", "-i", who, "sh", "-c",
            "mkdir stand-in && cat > stand-in/claude && chmod 755 stand-in/claude"
            " && git config --global user.name Walk && git config --global user.email walk@example.com",
            input=STAND_IN, step="the stand-in for Claude Code")  # fmt: skip

    def members(self, team):
        """The guide's list of TEAM's members: name to certificate."""
        shown = self.typed(
            BOB, block("aweb id team members", OWN).strip().replace("main:", f"{team}:")
        )
        rows = [line.split() for line in shown.replace("\r", "").splitlines()]
        head = next((i for i, r in enumerate(rows) if r[:1] == ["NAME"]), None)
        assert head is not None and rows[head][-1] == "CERTIFICATE", shown
        found = [(r[0], r[-1]) for r in rows[head + 1 :] if r]
        assert len(found) == len(dict(found)), f"a name is there twice: {found}"
        return dict(found)

    def lost_agent(self, wanted):
        """The lost agent, asking the team's service with its own key: whether
        the service answers it, or refuses it for a WANTED reason."""
        answer = self.person(
            "bash", "-c",
            'export PATH=$HOME/aweb:$PATH; home=$(find ~/acme -type d -name .aweb-standing-seat) && '
            'aweb --identity-home "$home" mail inbox --json; echo "exit $?"',
            check=False,
        )  # fmt: skip
        if answer.rstrip().endswith("exit 0"):
            return "accepted"
        return "refused" if re.search(wanted, answer) else f"failed: {answer}"

    def walk(self):
        self.certificates()
        run("docker", "network", "create", "--subnet", SUBNET, NAME)
        self.names()
        section("The servers, as the own-servers guide starts them")
        self.guide("cat > .env")
        self.guide("docker compose up --build -d")

        section("The computer that will be lost: steps 1 to 5")
        self.computer(PERSON)
        self.healthy()
        prepared = self.typed(
            PERSON,
            block(f"aweb org prepare {DOMAIN} --registry https://registry.{DOMAIN}", SERVERS).strip(),
        )  # fmt: skip
        value = re.search(r"awid=v1;[^\n\"]*", prepared)
        assert value, prepared
        self.names(f"--txt-record=_awid.{DOMAIN},{value[0].strip()}")
        self.typed(
            PERSON,
            block(f"aweb org create --root-domain {DOMAIN} acme --service https://aweb.{DOMAIN}", SERVERS).strip(),
        )  # fmt: skip
        add, spawn = (
            block(b, OWN).strip() for b in ("aweb machine add", "aweb spawn aweb-agent")
        )
        lost = self.machine_add(add)
        self.wake_running()
        self.spawned(PERSON, spawn)
        assert self.lost_agent("x") == "accepted", "the agent does not work at all"
        section("The copy of the keys, and the computer is lost")
        self.computer(BOB)
        run("bash", "-euo", "pipefail", "-c",
            f"docker exec {PERSON} sh -c 'tar -cf - -C ~/.config/aw/founder {DOMAIN}' |"
            f" docker exec -i {BOB} sh -c 'mkdir -p ~/.config/aw/founder && tar -xf - -C ~/.config/aw/founder'",
            step="the copy of the keys")  # fmt: skip
        run("docker", "pause", PERSON)

        section("If you lose this computer")
        self.typed(BOB, block("chmod -R go-rwx", OWN).strip(), at="/home/person")
        new = self.machine_add(add, who=BOB)
        assert new != lost, "the new computer has the lost one's ID"
        self.wake_running(BOB)
        ended = self.typed(
            BOB, block("aweb id revoke", OWN).strip().replace("did:aw:...", lost)
        )
        assert re.search(rf"^Revoked:\s+{lost}\s*$", ended, re.M), ended
        certificate = self.members("main").get(AGENT)
        assert certificate, f"{AGENT} is not in the list"
        removed = self.typed(
            BOB,
            block("aweb id team remove-member", OWN).strip().replace("CERT", certificate),
        )  # fmt: skip
        assert re.search(r"^Status:\s+revoked\s*$", removed, re.M), removed
        assert AGENT not in self.members("admin")

        section("Step 5 on the new computer: an agent of the same name")
        self.spawned(BOB, spawn)
        again = self.members("main").get(AGENT)
        assert again and again != certificate, "no new agent has the name"

        section("The lost computer's agent is out")
        run("docker", "unpause", PERSON)
        deadline = time.monotonic() + 130
        while (
            answer := self.lost_agent("certificate_revoked|standing_denied|has been revoked")
        ) != "refused":  # fmt: skip
            if time.monotonic() > deadline:
                raise SystemExit(f"the lost agent is not refused: {answer}")
            time.sleep(3)
        shown = self.typed(PERSON, "aweb status")
        assert (
            f"{AGENT} was started on a machine that has since been removed." in shown
        ), shown

        section("The new computer, cleaned up")
        self.typed(BOB, f"aweb retire {AGENT}")
        assert "This machine is removed." in self.typed(BOB, "aweb machine remove")
        say("\nWALKED")

    def spawned(self, who, spawn):
        shown = self.typed(who, spawn)
        assert f"{AGENT} is running. To talk to it, run:" in shown, shown


if __name__ == "__main__":
    main(LostComputer)
