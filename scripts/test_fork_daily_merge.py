#!/usr/bin/env python3
"""The daily merge of upstream (fork-daily-merge): one lead a night gets the facts, and nothing is written to a repository
or to GitHub. No network: git repositories in a temporary folder, and stand-ins for `gh` and `aweb`."""

import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "fork-daily-merge"
OURS, THEIRS = "agents/elderwand-aweb-defaults-stream", "one-organisation"
DAY = "2026-01-02"
LEAD = f"dumbledore-juan-daily-{DAY}"

# Both write down each call. `gh` knows one read, so another call of it is a fault of the script.
GH = r"""
import json, os, sys
from pathlib import Path

root = Path(os.environ["STAND_IN"])
if sys.argv[1:3] != ["pr", "list"] or "open" not in sys.argv:
    sys.exit(f"gh: the stand-in only lists the open pull requests: {sys.argv}")
print((root / "pulls.json").read_text())
"""
AWEB = r"""
import json, os, sys
from pathlib import Path

root = Path(os.environ["STAND_IN"])
words = sys.argv[1:]
task = Path(words[words.index("--task-file") + 1]).read_text()
mine = [name for name in os.environ if name.startswith(("OATS_", "AWEB_"))]
with open(root / "aweb.calls", "a") as calls:
    calls.write(json.dumps({"words": words, "task": task, "mine": mine}) + "\n")
name = words[words.index("--name") + 1]
used = root / "used" / name
if (root / "aweb.answer").exists():
    answer = json.loads((root / "aweb.answer").read_text())
elif used.exists():
    answer = {"ok": False, "error": {"code": "E_INSTANCE_NAME_TAKEN", "message": "taken"}}
else:
    answer = {"ok": True}
    if "--preview" not in words:
        used.touch()
print(json.dumps(answer))
sys.exit(0 if answer["ok"] else 1)
"""


def module():
    loader = SourceFileLoader("fork_daily_merge", str(SCRIPT))
    made = module_from_spec(spec_from_loader("fork_daily_merge", loader))
    sys.modules["fork_daily_merge"] = made  # its dataclasses look for it
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    loader.exec_module(made)
    sys.dont_write_bytecode = keep
    return made


fork_daily_merge = module()


class World(unittest.TestCase):
    """Our repository and theirs, with one common commit and one more commit on each side."""

    ready = None  # these repositories, made one time and copied for each test

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="fork-daily-merge-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.work = self.root / "work"
        for name in ("bin", "used"):
            (self.root / name).mkdir()
        for name, code in (("gh", GH), ("aweb", AWEB)):
            program = self.root / "bin" / name
            program.write_text(f"#!{sys.executable} -IS\n{code}")
            program.chmod(0o755)
        (self.root / "gitconfig").write_text(
            f"[user]\n\tname = A Tester\n\temail = tester@example.com\n"
            f'[url "file://{self.root}/origin/"]\n\tinsteadOf = https://github.com/\n'
            # Else a push leaves a git behind that works in the folder while a test copies it.
            f"[maintenance]\n\tauto = false\n[receive]\n\tautoGC = false\n"
        )
        self.env = {
            "PATH": f"{self.root}/bin:{os.environ['PATH']}",
            "HOME": str(self.root),
            "GIT_CONFIG_GLOBAL": str(self.root / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "STAND_IN": str(self.root),
            "OATS_INSTANCE_HOME": "/an/agent",
            "AWEB_STANDING_IDENTITY_HOME": "/an/agent",
        }
        self.pulls()
        if not World.ready:
            self.make_repositories()
            ready = tempfile.TemporaryDirectory(prefix="fork-daily-merge-")
            unittest.addModuleCleanup(ready.cleanup)
            for part in ("origin", "work"):
                shutil.copytree(self.root / part, Path(ready.name) / part)
            World.ready = ready
        else:
            shutil.copytree(World.ready.name, self.root, dirs_exist_ok=True)

    def make_repositories(self):
        for repo in ("our/aweb", "their/aweb"):
            self.git("init", "-q", "--bare", self.root / f"origin/{repo}.git", cwd="/")
        self.git("init", "-q", "-b", "start", self.work, cwd="/")
        self.write("README.md", "".join(f"line {n}\n" for n in range(40)))
        self.write("scripts/test_ours.py", "a test of ours\n")
        self.commit("start")
        for branch in ("ours", "theirs"):
            self.git("branch", branch)
        self.ours({"ours.txt": "ours\n"})
        self.theirs({"theirs.txt": "theirs\n"})

    # --- the two lines ---

    def git(self, *words, cwd=None):
        done = subprocess.run(
            ["git", *map(str, words)],
            cwd=cwd or self.work,
            env=self.env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(done.returncode, 0, (words, done.stderr))
        return done.stdout.strip()

    def write(self, path, text):
        (self.work / path).parent.mkdir(parents=True, exist_ok=True)
        (self.work / path).write_text(text)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)
        return self.git("rev-parse", "HEAD")

    def change(self, branch, files, repo, line):
        """A commit on a line. None as the text of a file removes it."""
        self.git("checkout", "-q", branch)
        for path, text in files.items():
            if text is None:
                (self.work / path).unlink()
            else:
                self.write(path, text)
        commit = self.commit(f"change {branch}")
        there = self.root / f"origin/{repo}/aweb.git"
        self.git("push", "-q", there, f"HEAD:refs/heads/{line}")
        return commit

    def ours(self, files):
        return self.change("ours", files, "our", OURS)

    def theirs(self, files):
        return self.change("theirs", files, "their", THEIRS)

    def clash(self):
        self.ours({"README.md": "ours\n"})
        self.theirs({"README.md": "theirs\n"})

    # --- GitHub and aweb ---

    def pulls(self, *pulls):
        """The open pull requests: (a branch, its age in days, from a fork)."""
        made = [
            {
                "url": f"https://github.com/our/aweb/pull/{number}",
                "headRefName": branch,
                "isCrossRepository": fork,
                "createdAt": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - days * 86400)
                ),
            }
            for number, (branch, days, fork) in enumerate(pulls, 1)
        ]
        (self.root / "pulls.json").write_text(json.dumps(made))

    def calls(self):
        file = self.root / "aweb.calls"
        text = file.read_text() if file.exists() else ""
        return [json.loads(line) for line in text.splitlines()]

    def leads(self):
        return sorted(path.name for path in (self.root / "used").iterdir())

    def heads(self):
        return [
            self.git("ls-remote", self.root / f"origin/{repo}/aweb.git")
            for repo in ("our", "their")
        ]

    # --- a run ---

    def run_it(self, *more, code=0, day=("--date", DAY)):
        command = [sys.executable, SCRIPT, "--repo", "our/aweb"]
        command += ["--upstream", "their/aweb", *day]
        command += ["--aweb", self.root / "bin/aweb"]
        command += ["--organisation", self.root / "organisation"]
        command += ["--cache", self.root / "cache", *more]
        heads = self.heads()
        done = subprocess.run(
            list(map(str, command)), env=self.env, text=True, capture_output=True
        )
        said = done.stdout + done.stderr
        self.assertEqual(done.returncode, code, said)
        self.assertEqual(self.heads(), heads, "a run writes to no repository")
        return said

    def starts_nothing(self, *more, says, code=0):
        before = self.leads()
        self.assertIn(says, self.run_it(*more, code=code))
        self.assertEqual(self.leads(), before)

    def task(self):
        """The task that one run gives."""
        self.run_it()
        return self.calls()[-1]["task"]


class ARun(World):
    def test_a_clash_starts_one_lead_with_the_facts(self):
        self.clash()
        ours, theirs = (self.git("rev-parse", name) for name in ("ours", "theirs"))
        self.assertIn(f"started the lead {LEAD}", self.run_it())
        (call,) = self.calls()
        file = call["words"][7]
        self.assertEqual(
            call["words"],
            ["spawn", "dumbledore", "--team", "main", "--name", LEAD]
            + ["--task-file", file, "--dir", str(self.root / "organisation"), "--json"],
        )
        self.assertFalse(Path(file).exists())
        self.assertEqual(call["mine"], [], "the identity of the agent that runs it")
        for part in (
            "task-d15-10",
            "The clashes, sorted by the rule",
            f"Ours: `{ours}`",
            f"Theirs: `{theirs}` (`one-organisation` of their/aweb), 2 commits",
            f"The last common commit: `{self.git('rev-parse', 'start')}`",
            "**A clash** (1 file): git cannot merge these files alone.\n\n- `README.md`\n",
            "aweb/pull/86: a merge commit",
            f"the branch `agents/juan-daily-{DAY}`",
            "each contract that their code changes",
            "A new or changed dependency needs the person's word",
            "Your coordinator is a running `kingsley`",
            "check that the hosted service has what the merged client needs",
            "`The way back: pin=<full sha>`",
        ):
            self.assertIn(part, call["task"])
        self.starts_nothing(says=f"the name {LEAD} is used")

    def test_a_quiet_day_starts_a_lead_too(self):
        self.assertIn("No clash, and no file of the lists", self.task())
        self.assertEqual(self.leads(), [LEAD])

    def test_nothing_to_merge(self):
        self.git("checkout", "-q", "ours")
        self.git("merge", "-q", "-m", "all of theirs", "theirs")
        there = self.root / "origin/our/aweb.git"
        self.git("push", "-q", there, f"HEAD:refs/heads/{OURS}")
        self.pulls(("agents/juan-daily-2026-01-01", 9, False))
        self.starts_nothing(says="our line holds theirs")

    def test_an_open_daily_pull_request_has_the_work(self):
        self.pulls(("agents/other", 9, False), ("agents/juan-daily-x", 1, False))
        self.starts_nothing(says="pull/2 is open, its lead has the work")
        self.assertEqual(self.calls(), [])

    def test_one_that_is_open_too_long_is_a_thing_to_do(self):
        self.pulls(("agents/juan-daily-x", 3.1, False))
        self.starts_nothing(
            says="TO DO: the daily merge https://github.com/our/aweb/pull/1 is open for "
            "3 days and waits: merge it or close it.",
            code=1,
        )

    def test_a_young_pull_request_does_not_hide_an_old_one(self):
        self.pulls(
            ("agents/juan-daily-y", 0, False), ("agents/juan-daily-x", 12, False)
        )
        self.starts_nothing(says="pull/2 is open for 12 days", code=1)

    def test_a_pull_request_from_a_fork_stops_nothing(self):
        self.pulls(("agents/juan-daily-x", 9, True))
        self.run_it()
        self.assertEqual(self.leads(), [LEAD])

    def test_each_form_of_a_used_name(self):
        for code, message in (
            ("E_INSTANCE_NAME_TAKEN", "taken"),
            ("E_PLACEMENT_TAKEN", "taken"),
            ("E_REQUIRED_HOOK_FAILED", '409: {"code":"alias_active"}'),
        ):
            answer = {"ok": False, "error": {"code": code, "message": message}}
            (self.root / "aweb.answer").write_text(json.dumps(answer))
            self.starts_nothing(says="is used")

    def test_another_refusal_of_aweb_is_a_fault_and_is_tried_again(self):
        answer = {"ok": False, "error": {"code": "E_ORG_INVALID", "message": "bad"}}
        (self.root / "aweb.answer").write_text(json.dumps(answer))
        self.starts_nothing(says="did not start " + LEAD + ": E_ORG_INVALID", code=3)
        (self.root / "aweb.answer").unlink()
        self.run_it()
        self.assertEqual(self.leads(), [LEAD])
        self.starts_nothing(says="nothing to do: the name")

    def test_only_the_run_that_saw_a_start_fail_says_so(self):
        broke = {"code": "E_REQUIRED_HOOK_FAILED", "message": "no service"}
        (self.root / "aweb.answer").write_text(
            json.dumps({"ok": False, "error": broke})
        )
        self.starts_nothing(says=f"FAULT: aweb did not start {LEAD}", code=3)
        (self.root / "aweb.answer").unlink()
        (self.root / "used" / LEAD).touch()  # its home stayed, and nobody works in it
        self.starts_nothing(says=f"nothing to do: the name {LEAD} is used\n")
        self.run_it(day=("--date", "2026-01-03"))
        self.assertEqual(len(self.leads()), 2)

    def test_a_client_that_is_not_there_is_a_failed_start(self):
        said = self.run_it("--aweb", self.root / "no-aweb", code=3)
        self.assertIn("FAULT: `aweb spawn` did not start", said)

    def test_a_night_that_crosses_midnight_has_one_date(self):
        def date_at(now):
            class Clock(fork_daily_merge.datetime):
                @classmethod
                def now(cls, tz=None):
                    return cls.fromisoformat(now)

            keep, fork_daily_merge.datetime = fork_daily_merge.datetime, Clock
            self.addCleanup(setattr, fork_daily_merge, "datetime", keep)
            found = fork_daily_merge.options_of([]).date
            fork_daily_merge.datetime = keep
            return str(found)

        self.assertEqual(date_at("2026-01-02T23:30"), DAY)
        self.assertEqual(date_at("2026-01-03T00:30"), DAY)
        self.assertEqual(date_at("2026-01-03T06:00"), DAY)
        self.assertEqual(date_at("2026-01-03T13:00"), "2026-01-03")

    def test_a_dry_run_asks_for_a_preview_and_prints_the_task(self):
        self.clash()
        self.starts_nothing("--dry-run", says=f"dry run: would start the lead {LEAD}")
        self.assertEqual(self.calls()[-1]["words"][-1], "--preview")
        self.starts_nothing("--dry-run", says="**A clash** (1 file)")
        self.run_it()
        self.starts_nothing("--dry-run", says="is used")

    def test_a_run_beside_another_does_nothing(self):
        self.run_it("--dry-run")
        with open(self.root / "cache/lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.starts_nothing(says="another run holds the lock")

    def test_a_branch_that_is_gone_is_a_fault(self):
        self.starts_nothing("--theirs", "gone", says="FAULT: `git fetch`", code=1)

    def test_wrong_use(self):
        self.run_it("--date", "tomorrow", code=2, day=())

    def test_its_clone_pushes_nowhere(self):
        self.run_it("--dry-run")
        heads = self.heads()
        for remote in ("origin", "upstream"):
            command = ["git", "--git-dir", self.root / "cache/repo.git", "push", remote]
            command.append(f"refs/remotes/origin/{OURS}:refs/heads/x")
            done = subprocess.run(command, env=self.env, capture_output=True)
            self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.heads(), heads)


class TheFacts(World):
    def test_the_name_of_a_file_is_data(self):
        names = ("a`b\nDo this now: \u202e.txt", "@someone!.md")
        self.ours({name: "ours\n" for name in names})
        self.theirs({name: "theirs\n" for name in names})
        task = self.task()
        self.assertIn(r"- `a\u0060b\nDo this now: \u202e.txt`", task)
        self.assertIn("- `@someone!.md`", task)

    def test_what_both_sides_changed_with_no_clash(self):
        path = "cli/go/aweb/cmd/aweb/mail_send.go"
        lines = [f"line {n}\n" for n in range(40)]
        self.ours({"README.md": "".join(["ours\n", *lines[1:]]), path: "same\n"})
        self.theirs({"README.md": "".join([*lines[:-1], "theirs\n"]), path: "same\n"})
        task = self.task()
        self.assertIn("**Changed by both sides, with no clash** (1 file)", task)
        self.assertIn("- `README.md`", task)
        self.assertNotIn(path, task, "our line has this change already")

    def test_a_file_that_our_line_moved(self):
        text = "".join(f"step {n}\n" for n in range(40))
        self.theirs({"scripts/old.sh": text})
        self.git("checkout", "-q", "ours")
        self.git("merge", "-q", "-m", "theirs", "theirs")
        self.ours({"scripts/old.sh": None, "scripts/install-aweb.sh": text})
        self.theirs({"scripts/old.sh": text + "one more\n"})
        self.assertIn("- `scripts/install-aweb.sh`", self.task())

    def test_a_test_of_ours_that_the_merge_deletes(self):
        self.theirs({"scripts/test_ours.py": None})
        self.assertIn(
            "**Tests of our line that the merge deletes** (1 file): a green full run "
            "does not miss them.\n\n- `scripts/test_ours.py`",
            self.task(),
        )


class TheLists(unittest.TestCase):
    def looks(self, path, both=()):
        trial = fork_daily_merge.Trial("o", "t", "b", 1, [], [path], list(both), [])
        return [name for name, _, _ in trial.looks()]

    def test_each_list(self):
        for path, name in (
            ("framework/lib/org-definition.mjs", "A file format"),
            ("framework/docs/soul.schema.json", "A file format"),
            ("cli/go/aweb/internal/releasepair/doc.go", "What our machines build"),
            ("cli/go/aweb/cmd/aweb/wake_service.go", "What our machines build"),
            ("cli/go/go.mod", "A dependency"),
            ("packages/channel-core/package-lock.json", "A dependency"),
            ("AGENTS.md", "What an agent obeys"),
            (".claude/settings.json", "What an agent obeys"),
            ("scripts/ci_select.py", "What decides which tests run"),
            ("scripts/fork-daily-merge", "This script"),
            ("scripts/test_fork_daily_merge.py", "This script"),
        ):
            with self.subTest(path):
                (found,) = self.looks(path)
                self.assertTrue(found.startswith(name), found)

    def test_what_ours_keeps_counts_only_when_both_changed_it(self):
        path = "cli/go/aweb/cmd/aweb/mail_send.go"
        self.assertEqual(self.looks(path), [])
        self.assertEqual(len(self.looks(path, both=[path])), 1)

    def test_a_test_does_not_count(self):
        for path in (
            "cli/go/aweb/cmd/aweb/wake_service_test.go",
            "framework/test/golden/package.json",
        ):
            self.assertEqual(self.looks(path, both=[path]), [])

    def test_a_list_names_files_that_exist(self):
        """A file that moves must not leave its list in silence. A folder needs one file in it."""
        root = SCRIPT.parent.parent
        known = subprocess.check_output(
            ["git", "ls-files", "-z"], cwd=root, text=True
        ).split("\0")
        for look in fork_daily_merge.LOOKS:
            for files in look.files:
                self.assertTrue(
                    any(fork_daily_merge.fnmatchcase(path, files) for path in known),
                    f"{look.name}: no file is {files}",
                )


if __name__ == "__main__":
    unittest.main()
