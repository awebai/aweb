#!/usr/bin/env python3
"""service-accepts asks the service as each agent, with that agent's own client. No network: the clients are stand-ins
that write down how they were run."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "service-accepts"
TOO_OLD = {
    "code": "http_error",
    "message": "the sentence of the service",
    "http_status": 401,
    "reason": "client_too_old",
}

# Its answer is the file `answer.json` beside it: {"exit", "out"}. Asked to run on, it is an agent's channel.
CLIENT = """#!{python}
import json, os, sys, time
from pathlib import Path

here = Path(sys.argv[0]).parent
mine = sorted(name for name in os.environ if name.startswith(("AWEB_", "OATS_")))
with open(here.parent / "calls.jsonl", "a") as calls:
    calls.write(json.dumps({{"build": here.name, "words": sys.argv[1:], "cwd": os.getcwd(), "mine": mine}}) + "\\n")
if sys.argv[1:] == ["status", "--json"]:
    print((here.parent / "status.json").read_text())
    sys.exit(0)
answer = json.loads((here / "answer.json").read_text())
print(answer["out"])
sys.exit(answer["exit"])
"""


class ServiceAccepts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.rows = []
        self.client("newest", 0, {"inbound_mode": "open", "alias": "private words"})

    def client(self, build, code, out):
        path = self.root / build / "aweb"
        path.parent.mkdir()
        path.write_text(CLIENT.format(python=sys.executable))
        path.chmod(0o755)
        text = out if isinstance(out, str) else json.dumps(out)
        (path.parent / "answer.json").write_text(json.dumps({"exit": code, "out": text}))

    def agent(self, name, build, *, seat=True, launched=True):
        home = self.root / "agents" / name
        (home / ".aweb-standing-seat").mkdir(parents=True)
        if seat:
            (home / ".aweb-standing-seat/teams.yaml").write_text("")
        self.rows.append(
            {
                "instance": name,
                "home": str(home),
                "launched": launched,
                "running": False,
                # The launcher's build, which a refresh leaves as it is: never the one to ask.
                "launch": {"executable": str(self.root / "launcher/claude-stream")},
                "capabilityRuntime": [
                    {"id": "oats.core", "settings": {}},
                    {"id": "aweb.messaging", "settings": {"client_path": str(self.root / build / "aweb")}},
                ],
            }
        )
        return home

    def run_script(self, *words):
        status = {"ok": True, "result": {"agents": [{"instances": [row]} for row in self.rows]}}
        (self.root / "status.json").write_text(json.dumps(status))
        return subprocess.run(
            [sys.executable, SCRIPT, "--dir", self.root, "--aweb", self.root / "newest/aweb", *words],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "AWEB_STANDING_IDENTITY_HOME": "/the/caller", "OATS_INSTANCE": "caller"},
        )

    def calls(self):
        return [json.loads(line) for line in (self.root / "calls.jsonl").read_text().splitlines()]

    def test_each_agent_is_asked_once_with_its_own_client_from_its_own_home(self):
        self.client("older", 0, {"inbound_mode": "open"})
        homes = {"newest": self.agent("ann", "newest"), "older": self.agent("bob", "older")}
        done = self.run_script()
        self.assertEqual((done.returncode, done.stdout), (0, "0 refused, 0 restart, 0 no answer, 0 not asked, 2 accepted\n"), done.stderr)
        listed, *asked = self.calls()
        self.assertEqual(listed["words"], ["status", "--json"])
        self.assertEqual(
            {call["build"]: (call["words"], call["cwd"]) for call in asked},
            {
                build: (["--identity-home", f"{home}/.aweb-standing-seat", "inbound-mode", "--json"], str(home))
                for build, home in homes.items()
            },
        )
        self.assertEqual(len(asked), 2)
        self.assertEqual([call["mine"] for call in self.calls()], [[], [], []], "the caller's own identity is not handed on")

    def test_a_refused_agent_is_named_with_the_code(self):
        self.client("older", 2, {"error": TOO_OLD})
        self.agent("ann", "newest")
        self.agent("bob", "older")
        done = self.run_script()
        self.assertEqual(done.returncode, 1)
        self.assertEqual(
            done.stdout.splitlines(),
            [f"refused: bob (older): client_too_old HTTP 401: {TOO_OLD['message']}", "1 refused, 0 restart, 0 no answer, 0 not asked, 1 accepted"],
        )

    def test_the_words_of_a_refusal_stay_on_one_line_and_steer_no_terminal(self):
        for build, name in (("older", "reason"), ("oldest", "message")):
            self.client(build, 2, {"error": {**TOO_OLD, name: "one\ntwo\x1b[31m\u202e three"}})
            self.agent(build, build)
        done = self.run_script()
        self.assertEqual(done.returncode, 1)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                f"refused: older (older): one two[31m three HTTP 401: {TOO_OLD['message']}",
                "refused: oldest (oldest): client_too_old HTTP 401: one two[31m three",
                "2 refused, 0 restart, 0 no answer, 0 not asked, 0 accepted",
            ],
        )

    def test_a_fault_of_the_script_is_not_a_refusal(self):
        self.agent("ann", "newest")
        self.rows[-1]["capabilityRuntime"][1]["settings"]["client_path"] = 5
        done = self.run_script()
        self.assertEqual((done.returncode, done.stdout), (3, ""))
        self.assertIn("Traceback", done.stderr)

    def test_an_answer_of_the_service_is_not_printed(self):
        self.agent("ann", "newest")
        for words in ((), ("--json",)):
            done = self.run_script(*words)
            self.assertNotIn("private words", done.stdout + done.stderr)
        self.assertEqual(json.loads(done.stdout)["agents"], [{"agent": "ann", "client": "newest", "answer": "accepted", "why": ""}])

    def test_a_service_that_is_away_is_no_refusal(self):
        away = {
            "away": {"error": {"code": "http_error", "message": "http 503", "http_status": 503}},
            "shut": {"error": {"code": "error", "message": "connection refused"}},
            "busy": {"error": {"code": "http_error", "message": "slow down", "http_status": 429}},
            "words": "not JSON",
        }
        for build, out in away.items():
            self.client(build, 2, out)
            self.agent(build, build)
        self.client("empty", 0, "{}")
        self.agent("empty", "empty")
        self.agent("gone", "no-such-build")
        done = self.run_script()
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertEqual(done.stdout.splitlines()[-1], "0 refused, 0 restart, 6 no answer, 0 not asked, 0 accepted")

    def test_an_agent_that_cannot_be_asked_is_not_counted_as_accepted(self):
        self.agent("ann", "newest")
        self.agent("no-seat", "newest", seat=False)
        self.agent("no-client", "newest")
        del self.rows[-1]["capabilityRuntime"][1]["settings"]["client_path"]
        done = self.run_script()
        self.assertEqual(done.returncode, 3, "a caller that reads only the code must not take it as: all accepted")
        self.assertEqual(
            done.stdout.splitlines(),
            [
                "not asked: no-client (no client): its home names no client",
                "not asked: no-seat (no client): it has no seat in a team",
                "0 refused, 0 restart, 0 no answer, 2 not asked, 1 accepted",
            ],
        )
        self.assertEqual(len(self.calls()), 2, "the list, and ann")

    def test_a_home_that_never_got_a_seat_is_listed_and_is_no_error(self):
        self.agent("ann", "newest")
        self.agent("left-over", "newest", seat=False, launched=None)
        del self.rows[-1]["capabilityRuntime"]
        done = self.run_script()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                "no seat, not asked: left-over: its start failed before it joined a team",
                "0 refused, 0 restart, 0 no answer, 0 not asked, 1 accepted",
            ],
        )
        self.assertEqual(len(self.calls()), 2, "the list, and ann")
        answer = json.loads(self.run_script("--json").stdout)
        self.assertEqual([line["agent"] for line in answer["agents"]], ["ann"])
        self.assertEqual(answer["homesWithNoSeat"], ["left-over"])

    def test_a_home_that_never_got_a_seat_hides_no_refusal(self):
        self.client("older", 2, {"error": TOO_OLD})
        self.agent("bob", "older")
        self.agent("left-over", "newest", seat=False, launched=None)
        self.assertEqual(self.run_script().returncode, 1)
        # Also when another soul's failed start left a home of the same name.
        self.rows[-1]["instance"] = "bob"
        done = self.run_script()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertRegex(done.stdout, r"(?m)^refused: bob ")
        self.assertRegex(done.stdout, r"(?m)^no seat, not asked: bob:")

    def test_a_seat_that_cannot_be_asked_stays_an_error(self):
        self.agent("ann", "newest")
        whole = list(self.rows)

        def lost_its_seat():
            self.agent("lost", "newest", seat=False)

        def has_a_seat_and_no_client():
            self.agent("no-client", "newest", launched=None)
            del self.rows[-1]["capabilityRuntime"]

        def has_half_a_membership():
            home = self.agent("half", "newest", seat=False, launched=None)
            (home / ".aweb-standing-seat/team-certs").mkdir()

        def runs_now():
            self.agent("runs", "newest", seat=False, launched=None)
            self.rows[-1]["running"] = True

        def nobody_can_say_whether_it_runs():
            self.agent("in-doubt", "newest", seat=False, launched=None)
            self.rows[-1]["running"] = None

        def a_client_runs_for_it():
            self.runs_on(self.root / "older/aweb", self.agent("client-runs", "newest", seat=False, launched=None))

        cases = [lost_its_seat, has_a_seat_and_no_client, has_half_a_membership, runs_now, nobody_can_say_whether_it_runs]
        if Path("/proc/self/exe").exists():
            cases.append(a_client_runs_for_it)
        for case in cases:
            with self.subTest(case.__name__):
                self.rows = list(whole)
                case()
                done = self.run_script()
                self.assertEqual(done.returncode, 3, done.stdout)
                self.assertRegex(done.stdout, r"(?m)^not asked: ")
                self.assertNotIn("no seat, not asked", done.stdout)

    def test_only_homes_that_never_got_a_seat_is_a_fault(self):
        self.agent("left-over", "newest", seat=False, launched=None)
        done = self.run_script()
        self.assertEqual(done.returncode, 2, "nobody was asked: it must not read as: all accepted")
        self.assertIn("nobody was asked", done.stderr)

    def test_the_help_says_how_it_is_used_and_the_exit_codes(self):
        done = self.run_script("--help")
        self.assertEqual(done.returncode, 0)
        self.assertRegex(" ".join(done.stdout.split()), "run by hand.* may renew the seat's member statement in `teams.yaml`")
        self.assertRegex(done.stdout, r"(?s)Exit codes:.* 0 .* 1 .* 2 .* 3 .*no seat or no client")

    def test_no_agent_at_all_is_a_fault(self):
        done = self.run_script()
        self.assertEqual((done.returncode, done.stdout), (2, ""), "a wrong folder must not read as: all accepted")
        self.assertIn("lists no agent", done.stderr)

    def test_agents_that_cannot_be_listed_are_a_fault(self):
        (self.root / "newest/aweb").write_text("#!/bin/sh\nexit 1\n")
        done = subprocess.run(
            [sys.executable, SCRIPT, "--dir", self.root, "--aweb", self.root / "newest/aweb"], capture_output=True, text=True, timeout=60
        )
        self.assertEqual((done.returncode, done.stdout), (2, ""))
        self.assertIn("did not list the agents", done.stderr)

    def runs_on(self, program, home):
        """`program` runs as the agent of `home`, until the test ends. A running program is known by its file, so it is a
        copy of a real one, not a script."""
        program.parent.mkdir(exist_ok=True)
        program.unlink(missing_ok=True)
        program.write_bytes(Path("/bin/sh").resolve().read_bytes())
        program.chmod(0o755)
        words = [program, "-c", "read line", "--identity-home", f"{home}/.aweb-standing-seat"]
        runs = subprocess.Popen(words, stdin=subprocess.PIPE)
        self.addCleanup(runs.communicate)
        return runs

    @unittest.skipUnless(Path("/proc/self/exe").exists(), "it reads /proc")
    def test_another_program_that_still_runs_is_asked_too(self):
        runs = self.runs_on(self.root / "older/aweb", self.agent("ann", "newest"))
        done = self.run_script()
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertIn("no answer: ann (older): this other program still runs: restart the agent.", done.stdout)
        self.assertIn("1 accepted", done.stdout)
        self.assertIsNone(runs.poll(), "it stops nothing")

    @unittest.skipUnless(Path("/proc/self/exe").exists(), "it reads /proc")
    def test_a_program_that_only_starts_a_client_is_no_old_client(self):
        runs = self.runs_on(self.root / "bin/timeout", self.agent("ann", "newest"))
        done = self.run_script()
        self.assertEqual((done.returncode, done.stdout), (0, "0 refused, 0 restart, 0 no answer, 0 not asked, 1 accepted\n"))
        self.assertIsNone(runs.poll(), "it stops nothing")

    @unittest.skipUnless(Path("/proc/self/exe").exists(), "it reads /proc")
    def test_a_program_that_was_replaced_while_it_runs_is_not_asked_as_the_new_one(self):
        self.client("moved", 0, {"inbound_mode": "open"})
        program = self.root / "moved/aweb"
        new = program.read_bytes()
        runs = self.runs_on(program, self.agent("ann", "moved"))
        program.unlink()
        program.write_bytes(new)
        program.chmod(0o755)
        done = self.run_script()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                "restart: ann (moved): an old program still runs, and its file was replaced: restart the agent",
                "0 refused, 1 restart, 0 no answer, 0 not asked, 1 accepted",
            ],
        )
        self.assertEqual([call["build"] for call in self.calls()], ["newest", "moved"], "the new client is asked once, for itself")
        self.assertIsNone(runs.poll(), "it stops nothing")


if __name__ == "__main__":
    unittest.main()
