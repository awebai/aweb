#!/usr/bin/env python3
"""Walk docs/own-domain-install.md, "If you lose this computer": its commands,
read from the guide itself.

    lost_computer.py PAIR OUT

PAIR, OUT, what it needs and what differs from a real server are walk.py's.
The organization is made as docs/own-servers-install.md's step 4 says, so its
keys are on the founder's computer. That computer is lost, and a second one
gets the copy of the keys and nothing else.

Claude Code is a stand-in that shows a start's confirmation and a session: what
an agent answers needs a signed-in one. Neither computer has a service manager,
so aweb runs in the background by the command that machine add prints;
service_computer.py walks a computer that has one.
"""

import json
import re
import time

from walk import (
    BOB,
    DOMAIN,
    NAME,
    PERSON,
    ROOT,
    SUBNET,
    Walk,
    block,
    label,
    main,
    run,
    say,
    section,
)

OWN = "own-domain-install.md"
AGENT = "aweb-agent-1"
# The stand-in the Go tests start in a real tmux: it shows the confirmation
# that the framework waits for at a start, and after its Enter a session.
STAND_IN = (
    "#!/usr/bin/env node\n"
    + (ROOT / "cli/go/aweb/cmd/aweb/testdata/stand-in-claude.js").read_text()
)
# What the registry answers a removed member that asks for a new standing
# statement, as the client says it (cli/go/aweb/cmd/aweb/member_standing.go).
# It has no reason of its own there, so the whole message is matched.
NO_STATEMENT = (
    "member standing: fetch exact member statement: registry http 409:"
    " Certificate has been revoked"
)


def lost_agent_answer(stdout):
    """What `aweb mail inbox --json; echo "exit $?"` printed: "accepted",
    "refused" when its one error says that the agent's certificate is revoked,
    or any other answer, as "failed: ..."."""
    body, _, exit_code = stdout.rstrip().rpartition("\nexit ")
    try:
        answer = json.loads(body)
    except ValueError:
        return f"failed: {stdout}"
    if exit_code == "0" and isinstance(answer.get("messages"), list):
        return "accepted"
    error = answer.get("error") or {}
    status = error.get("http_status")
    if exit_code != "0" and (
        (status, error.get("reason")) == (401, "certificate_revoked")
        or (status, error.get("message")) == (409, NO_STATEMENT)
    ):
        return "refused"
    return f"failed: {stdout}"


class LostComputer(Walk):
    def typed(self, who, command, at="/home/person/acme"):
        return self.at_terminal(
            f"export PATH=$HOME/aweb:$PATH; {command}", at, who=who,
            step=("lost: " if who == PERSON else "new: ") + label(command.split()),
        )  # fmt: skip

    def computer(self, who):
        self.start_person(who)
        self.person("sh", "-c", "git config --global user.name Walk && git config --global user.email walk@example.com",
                    who=who, step="the person's git")  # fmt: skip
        self.stand_in("claude", STAND_IN, who)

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

    def lost_agent(self):
        """The lost agent, asking the team's service with its own key."""
        return lost_agent_answer(
            self.person(
                "bash", "-c",
                'export PATH=$HOME/aweb:$PATH; home=$(find ~/acme -type d -name .aweb-standing-seat) && '
                'aweb --identity-home "$home" mail inbox --json 2>/dev/null; echo "exit $?"',
                check=False, step="lost: the agent's aweb mail inbox",
            )
        )  # fmt: skip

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
        self.vouches()
        self.own_organization(lambda command: self.typed(PERSON, command))
        add, spawn = (
            block(b, OWN).strip() for b in ("aweb machine add", "aweb spawn aweb-agent")
        )
        lost = self.machine_add(add)
        self.wake_running()
        self.spawned(PERSON, spawn)
        assert self.lost_agent() == "accepted", "the agent does not work at all"
        self.agent_writes("kept-words")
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
        # The copy brings the person back too: their mail from before is theirs.
        mail = self.typed(BOB, f"aweb mail inbox --team main:{DOMAIN} --show-all")
        assert "kept-words" in mail and "Before the loss" in mail, mail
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
        # A name aweb chooses is one the team has never had; a removed agent's
        # is given again when it is asked for.
        self.spawned(BOB, f"{spawn} --name {AGENT}")
        again = self.members("main").get(AGENT)
        assert again and again != certificate, "no new agent has the name"

        section("The lost computer's agent is out")
        run("docker", "unpause", PERSON)
        deadline = time.monotonic() + 130
        while (answer := self.lost_agent()) != "refused":
            if time.monotonic() > deadline:
                raise SystemExit(f"the lost agent is not refused: {answer}")
            time.sleep(3)

        section("The new computer, cleaned up")
        self.typed(BOB, f"aweb retire {AGENT} --yes")
        assert "This machine is removed." in self.typed(BOB, "aweb machine remove")
        say("\nWALKED")

    def agent_writes(self, words):
        """The agent that will be lost writes to its person."""
        self.person(
            "bash", "-c",
            'export PATH=$HOME/aweb:$PATH; aweb --identity-home "$(find ~/acme -type d -name .aweb-standing-seat)"'
            f" mail send --to person --subject {words} --body 'Before the loss'",
            step="lost: the agent's aweb mail send",
        )  # fmt: skip

    def spawned(self, who, spawn):
        shown = self.typed(who, spawn)
        assert f"{AGENT} is running. To talk to it, run:" in shown, shown


if __name__ == "__main__":
    main(LostComputer)
