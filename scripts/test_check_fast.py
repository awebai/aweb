#!/usr/bin/env python3
"""The fast check (check_fast.py) runs every test that its map promises, and says so when it cannot follow a change."""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_fast  # noqa: E402

AW = "github.com/awebai/aw/aweb"


def in_this_tree(path):
    return (check_fast.ROOT / path).exists()


def plan(*paths, exists=in_this_tree, naming=lambda _: set()):
    return check_fast.plan_of(list(paths), exists, naming)


class TheMap(unittest.TestCase):
    def test_a_change_of_the_client_selects_go_and_nothing_else(self):
        got = plan("cli/go/aweb/cmd/aweb/main.go")
        self.assertEqual(got.go, ["cli/go/aweb/cmd/aweb/main.go"])
        self.assertFalse(
            got.framework
            or got.packages
            or got.python
            or got.documents
            or got.unfollowed
        )

    def test_a_deleted_go_file_is_followed(self):
        got = plan("cli/go/aweb/cmd/aweb/gone.go")
        self.assertEqual(got.go, ["cli/go/aweb/cmd/aweb/gone.go"])
        self.assertEqual(got.unfollowed, [])

    def test_a_framework_module_selects_the_tests_with_its_name(self):
        capability = "framework/oats-package/capabilities"
        cases = {
            "framework/lib/organisation.mjs": "organisation",
            "framework/test/organisation.test.mjs": "organisation",
            f"{capability}/aweb-memory/lib/memory.mjs": "aweb-memory",
            f"{capability}/aweb-memory/injects/aweb-memory.md": "aweb-memory",
            f"{capability}/aweb-messaging/lib/stream-bridge.mjs": "aweb-messaging-stream-bridge",
        }
        for path, test in cases.items():
            with self.subTest(path=path):
                got = plan(path)
                self.assertTrue(got.framework)
                self.assertEqual(
                    got.framework_tests, {f"framework/test/{test}.test.mjs"}
                )
                self.assertIn("the framework's other tests", got.left)
                self.assertEqual(got.unfollowed, [])

    def test_a_framework_module_with_no_such_test_runs_the_few_tests_that_name_it(self):
        def followed(count):
            tests = {f"framework/test/{n}.test.mjs" for n in range(count)}
            got = plan("framework/lib/hook-env.mjs", naming=lambda _: tests)
            self.assertIn(got.framework_tests, (tests, set()))
            return bool(got.framework_tests), bool(got.unfollowed)

        self.assertEqual(followed(1), (True, False))
        self.assertEqual(followed(check_fast.FEW), (True, False))
        self.assertEqual(followed(check_fast.FEW + 1), (False, True))
        self.assertEqual(followed(0), (False, True))

    def test_the_kernel_that_every_test_names_is_not_followed(self):
        core = "framework/lib/core.mjs"
        self.assertGreater(len(check_fast.framework_tests_naming(core)), check_fast.FEW)
        self.assertEqual(
            plan(core, naming=check_fast.framework_tests_naming).unfollowed, [core]
        )

    def test_a_test_that_only_lists_files_is_no_test_of_them(self):
        module = "framework/lib/hook-env.mjs"
        self.assertIn(
            '"lib/hook-env.mjs"',
            (check_fast.ROOT / check_fast.ONLY_LISTS_FILES).read_text(),
        )
        self.assertEqual(
            plan(module, naming=check_fast.framework_tests_naming).unfollowed, [module]
        )

    def test_a_text_of_a_capability_that_no_test_reads_is_not_followed(self):
        text = "framework/oats-package/capabilities/aweb-messaging/injects/x.md"
        self.assertEqual(plan(text, exists=lambda p: p == text).unfollowed, [text])

    def test_two_files_of_one_name_are_told_apart(self):
        files = ["f/lib/command.mjs", "f/memory/lib/command.mjs", "f/lib/one.mjs"]
        self.assertEqual(check_fast.shortest_name("f/lib/one.mjs", files), "one.mjs")
        self.assertEqual(
            check_fast.shortest_name(files[1], files), "memory/lib/command.mjs"
        )
        self.assertEqual(check_fast.shortest_name(files[0], files), "f/lib/command.mjs")

    def test_a_change_of_channel_core_selects_each_package_that_builds_it_in(self):
        every = {
            "channel-core",
            "channel",
            "channel-standing",
            "pi-extension",
            "pi-standing",
        }
        self.assertEqual(plan("packages/channel-core/src/channel.ts").packages, every)
        self.assertEqual(plan("packages/channel/src/index.ts").packages, {"channel"})

    def test_the_agents_copy_of_the_plugin_is_named_as_left(self):
        for package, named in {
            "channel-core": True,
            "channel-standing": True,
            "channel": False,
        }.items():
            with self.subTest(package=package):
                left = "; ".join(
                    plan(f"packages/{package}/src/x.ts", exists=lambda _: True).left
                )
                self.assertEqual(
                    f"{check_fast.PLUGIN} is this build (`make test-channel-standing`"
                    in left,
                    named,
                )

    def test_the_packages_that_build_channel_core_in_are_the_ones_of_the_tree(self):
        links = subprocess.run(
            [
                "git",
                "grep",
                "-l",
                '"file:../channel-core"',
                "--",
                "packages/*/package.json",
            ],
            cwd=check_fast.ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        self.assertEqual(
            sorted(p.split("/")[1] for p in links), sorted(check_fast.BUILD_CORE_IN)
        )

    def test_a_change_of_python_names_each_part_whose_tests_it_can_break(self):
        got = plan("server/src/aweb/__init__.py")
        self.assertEqual(got.python, {"server": ["server/src/aweb/__init__.py"]})
        self.assertEqual(got.left, {"the tests of server", check_fast.START_THE_STACK})
        got = plan("awid/src/awid/__init__.py")
        self.assertEqual(
            list(got.python), ["awid", "server", "key-holder", "mailbox-verifier"]
        )
        self.assertLessEqual({"the tests of awid", "the tests of server"}, got.left)

    def test_the_parts_that_import_a_part_are_the_ones_of_the_tree(self):
        for part, importers in check_fast.PYTHON_PARTS.items():
            package = {"server": "aweb", "awid": "awid"}.get(
                part, f"aweb_{part.replace('-', '_')}"
            )
            found = subprocess.run(
                [
                    "git",
                    "grep",
                    "-lE",
                    rf"^\s*(from|import) {package}(\.|\s|$)",
                    "--",
                    "*/src/*.py",
                ],
                cwd=check_fast.ROOT,
                capture_output=True,
                text=True,
            ).stdout.split()
            with self.subTest(part=part):
                self.assertEqual(
                    {f.split("/")[0] for f in found} - {part}, set(importers)
                )

    def test_tests_that_github_does_not_run_are_named_with_their_target(self):
        self.assertIn(
            "the tests of key-holder (`make test-key-holder`; no check on GitHub runs it)",
            plan("key-holder/src/aweb_key_holder/__init__.py").left,
        )
        self.assertEqual(check_fast.on_github("awid/src/awid/x.py"), "")
        makefile = (check_fast.ROOT / "Makefile").read_text()
        workflows = "".join(
            f.read_text() for f in (check_fast.ROOT / ".github/workflows").glob("*.yml")
        )
        for target in check_fast.NOT_ON_GITHUB.values():
            with self.subTest(target=target):
                self.assertIn(f"\n{target.removeprefix('make ')}:", makefile)
                self.assertNotRegex(workflows, rf"{target}\b(?!-)")

    def test_a_guide_selects_the_documents_checks(self):
        got = plan("docs/mail-and-chat.md", "changelog/an-entry.md", "AGENTS.md")
        self.assertTrue(got.documents)
        self.assertEqual(got.unfollowed, [])

    def test_a_guide_of_the_framework_is_followed_with_no_test(self):
        got = plan("framework/docs/capabilities.md", "framework/README.md")
        self.assertTrue(got.documents and got.framework)
        self.assertEqual((got.framework_tests, got.unfollowed), (set(), []))

    def test_a_vector_is_looked_for_in_the_client_s_tests(self):
        vector = "docs/vectors/id-certificates-v1.json"
        self.assertEqual(plan(vector).named, {vector})
        self.assertIn("channel-core", plan(vector).packages)
        self.assertEqual(plan(vector).left, {check_fast.READ_THE_DOCUMENTS})
        self.assertIn(
            "cli/go/aweb/internal/personlocal/person_test.go",
            check_fast.tests_that_name({vector}),
        )
        self.assertEqual(check_fast.tests_that_name(set()), set())

    def test_a_script_with_a_test_selects_that_test(self):
        self.assertEqual(
            plan("scripts/check_fast.py").scripts, {"scripts/test_check_fast.py"}
        )
        self.assertEqual(
            plan("scripts/test_check_fast.py").scripts, {"scripts/test_check_fast.py"}
        )
        self.assertEqual(
            plan("scripts/fork-daily-merge").scripts,
            {"scripts/test_fork_daily_merge.py"},
        )

    def test_a_program_with_the_name_of_a_test_is_not_followed(self):
        for path in check_fast.NO_UNIT_TESTS:
            with self.subTest(path=path):
                got = plan(path)
                self.assertEqual((got.scripts, got.unfollowed), (set(), [path]))
        with_no_test = tuple(
            f"scripts/{file.name}"
            for file in sorted(HERE.glob("test_*.py"))
            if not re.search(r"TestCase|def load_tests", file.read_text())
        )
        self.assertEqual(check_fast.NO_UNIT_TESTS, with_no_test)
        self.assertIn(
            "make test-federation-authority-mutations",
            check_fast.on_github("scripts/test_federation_authority_mutations.py"),
        )

    def test_what_the_map_cannot_follow_is_said(self):
        for path in (
            ".github/workflows/client.yml",
            "Makefile",
            "cli/go/cmd/aw/main.go",
            "cli/go/go.mod",
            "framework/package.json",
            "framework/lib/gone.mjs",
            "framework/packages/client/lib/x.mjs",
            "framework/test/helpers/x.mjs",
            "framework/test/golden/x/AGENTS.md",
            f"{check_fast.PLUGIN}/dist/index.js",
            "framework/oats-package/capabilities/aweb-memory/injects/gone.md",
            "packages/channel-core/package-lock.json",
            "packages/channel-core/src/gone.ts",
            "packages/claude-skills/x.json",
            "packages/channel/skills/a/SKILL.md",
            "server/README.md",
            "server/uv.lock",
            "server/src/aweb/migrations/x.sql",
            "scripts/thread-scenarios.sh",
            "a-new-folder/x.py",
        ):
            with self.subTest(path=path):
                got = plan(
                    path,
                    exists=lambda p: (
                        "gone" not in p and not p.startswith("scripts/test_thread")
                    ),
                )
                self.assertEqual(got.unfollowed, [path])


class TheGoPackages(unittest.TestCase):
    LISTED = [
        {"ImportPath": f"{AW}/awid", "Dir": "cli/go/aweb/awid", "Deps": ["fmt"]},
        {"ImportPath": f"{AW}/chat", "Dir": "cli/go/aweb/chat", "Deps": [f"{AW}/awid"]},
        {
            "ImportPath": f"{AW}/helper",
            "Dir": "cli/go/aweb/helper",
            "Deps": [f"{AW}/awid"],
        },
        {
            "ImportPath": f"{AW}/uses",
            "Dir": "cli/go/aweb/uses",
            "TestImports": [f"{AW}/helper"],
        },
        {"ImportPath": f"{AW}/alone", "Dir": "cli/go/aweb/alone"},
    ]

    def of(self, *changed, named=()):
        got = check_fast.go_packages_of(list(changed), set(named), self.LISTED)
        return [p.removeprefix(f"{AW}/") for p in got]

    def test_a_changed_package_brings_all_that_import_it_also_from_a_test(self):
        self.assertEqual(
            self.of("cli/go/aweb/awid/did.go"), ["awid", "chat", "helper", "uses"]
        )

    def test_a_changed_test_brings_its_own_package_alone(self):
        self.assertEqual(self.of("cli/go/aweb/awid/did_test.go"), ["awid"])

    def test_a_package_that_scans_or_builds_more_than_it_imports_comes_with_it(self):
        scans = {
            "ImportPath": f"{AW}/internal/registrysel",
            "Dir": "cli/go/aweb/internal/registrysel",
        }
        wake = {"ImportPath": f"{AW}/internal/wake", "Dir": "cli/go/aweb/internal/wake"}
        listed = [*self.LISTED, scans, wake]
        for path, more in {
            "alone/x.go": [scans],
            "cmd/aweb/wake_run.go": [scans, wake],
        }.items():
            with self.subTest(path=path):
                got = check_fast.go_packages_of([f"cli/go/aweb/{path}"], set(), listed)
                self.assertEqual(
                    [p for p in got if "/internal/" in p],
                    [p["ImportPath"] for p in more],
                )

    def test_the_packages_of_that_list_are_in_the_client(self):
        for package in (*check_fast.READS, *check_fast.SPLIT):
            self.assertTrue(in_this_tree(f"cli/go/{package}"), package)

    def test_a_file_under_a_package_belongs_to_it(self):
        self.assertEqual(self.of("cli/go/aweb/alone/testdata/deep/x.json"), ["alone"])

    def test_a_test_that_reads_a_changed_file_brings_its_package(self):
        self.assertEqual(self.of(named=["cli/go/aweb/alone/x_test.go"]), ["alone"])

    def test_two_packages_of_one_name_do_not_share_a_folder(self):
        two = [AW, f"{AW}/chat", f"{AW}/cmd/aweb"]
        programs = check_fast.test_programs(two, Path("/s"))
        self.assertEqual(
            [str(p) for p in programs.values()],
            ["/s/0/aweb.test", "/s/0/chat.test", "/s/1/aweb.test"],
        )


class TheSlowTests(unittest.TestCase):
    SNAPSHOT = "TestRefusedMessageReturnsFromFreshSnapshot"
    VERBS = "TestTheEverydayVerbsReachTheFramework"

    def test_a_slow_test_is_left_unless_the_change_is_about_it(self):
        tests = [self.SNAPSHOT, self.VERBS, "TestQuick"]
        client = check_fast.CLIENT
        for changed, left in {
            "cmd/aweb/mail.go": {self.SNAPSHOT, self.VERBS},
            "internal/wake/refused_snapshot_test.go": {self.VERBS},
            "cmd/aweb/spawn.go": {self.SNAPSHOT},
        }.items():
            with self.subTest(changed=changed):
                got = check_fast.left_as_slow(tests, [f"{client}/{changed}"])
                self.assertEqual(got, left)

    def test_each_name_and_path_of_the_list_is_in_the_client(self):
        files = [
            str(p.relative_to(check_fast.ROOT / check_fast.CLIENT))
            for p in (check_fast.ROOT / check_fast.CLIENT).rglob("*.go")
        ]
        tests = "".join(
            (check_fast.ROOT / check_fast.CLIENT / f).read_text()
            for f in files
            if f.endswith("_test.go")
        )
        for name, paths in check_fast.SLOW.items():
            self.assertIn(f"func {name}", tests)
            for path in paths:
                self.assertTrue(any(f.startswith(path) for f in files), path)


class TheAnswerOfATestProcess(unittest.TestCase):
    @staticmethod
    def ended(test, how, said=""):
        return [
            {"Action": "output", "Test": test, "Output": said},
            {"Action": how, "Test": test},
        ]

    def test_a_failure_is_red_and_a_missing_postgresql_is_not(self):
        got = check_fast.read_go_events(
            ["TestA", "TestB", "TestC"],
            [
                *self.ended("TestA", "pass"),
                *self.ended("TestB", "fail", check_fast.NEEDS_POSTGRESQL),
                *self.ended("TestC", "fail", "want 1, got 2"),
            ],
        )
        self.assertEqual((list(got.red), got.left, got.passed), (["TestC"], 1, 1))

    def test_a_subtest_that_fails_beside_one_that_needs_postgresql_is_red(self):
        got = check_fast.read_go_events(
            ["TestA"],
            [
                *self.ended("TestA/one", "fail", check_fast.NEEDS_POSTGRESQL),
                *self.ended("TestA/two", "fail", "want 1, got 2"),
                *self.ended("TestA", "fail"),
            ],
        )
        self.assertEqual(list(got.red), ["TestA/two"])

    def test_a_test_that_never_ended_is_red(self):
        got = check_fast.read_go_events(["TestA", "TestB"], self.ended("TestA", "pass"))
        self.assertEqual(list(got.red), ["TestB"])

    def test_the_client_still_says_it_with_these_words(self):
        for file in ("stack_test.go", "stack_unix_test.go"):
            self.assertIn(
                check_fast.NEEDS_POSTGRESQL,
                (check_fast.ROOT / check_fast.CLIENT / "cmd/aweb" / file).read_text(),
            )


class TheRest(unittest.TestCase):
    def test_the_load_decides_how_many_run_at_once(self):
        self.assertEqual(
            [check_fast.workers_at(n) for n in (0, 8, 8.1, 24, 24.1)], [4, 4, 2, 2, 0]
        )

    def test_red_wins_over_the_full_gate(self):
        self.assertEqual(check_fast.exit_of(True, []), 0)
        self.assertEqual(check_fast.exit_of(False, ["Makefile"]), 1)
        self.assertEqual(check_fast.exit_of(True, ["Makefile"]), 6)

    def test_the_framework_s_tests_start_outside_the_tree_and_find_its_files(self):
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(check_fast.framework_outside(Path(scratch)))
            self.assertFalse(folder.resolve().is_relative_to(check_fast.ROOT))
            self.assertTrue(
                (folder / "bin/oats.mjs").samefile(
                    check_fast.ROOT / "framework/bin/oats.mjs"
                )
            )
        self.assertTrue(in_this_tree("framework/bin/oats.mjs"))

    def test_a_test_gets_nothing_of_the_agent_that_runs_it(self):
        mine = {
            "OATS_INSTANCE": "a",
            "AWEB_STANDING_CLIENT": "b",
            "TMUX_PANE": "c",
            "PGHOST": "d",
            "LANG": "e",
        }
        with mock.patch.dict(os.environ, mine):
            env = check_fast.environment()
        self.assertEqual(
            {k: env.get(k) for k in mine}, {**dict.fromkeys(mine), "LANG": "e"}
        )

    def test_every_kind_of_change_counts_from_the_merge_base(self):
        with tempfile.TemporaryDirectory() as folder:
            tree = Path(folder)

            def git(*args):
                subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid", *args],
                    cwd=tree,
                    check=True,
                    capture_output=True,
                )

            git("init", "-b", "line")
            for name in ("kept", "deleted", "edited", "moved"):
                (tree / name).write_text(name * 20)
            git("add", ".")
            git("commit", "-m", "base")
            git("switch", "-c", "work")
            (tree / "committed").write_text("x")
            git("mv", "moved", "moved here")
            git("add", ".")
            git("commit", "-m", "work")
            git("switch", "line")
            (tree / "of the line").write_text("x")
            git("add", ".")
            git("commit", "-m", "the line moved")
            git("switch", "work")
            (tree / "edited").write_text("y")
            (tree / "deleted").unlink()
            (tree / "new").write_text("x")
            want = ["committed", "deleted", "edited", "moved", "moved here", "new"]
            self.assertEqual(check_fast.changed_since("line", tree), want)
            self.assertIsNone(check_fast.changed_since("no-such-ref", tree))


class TheInstalls(unittest.TestCase):
    CHECK = ["npm", "--prefix", "framework", "run", "check:installed"]

    def installs(self, *paths, installed):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for part in ["framework", "packages/pi-standing"] if installed else []:
                (root / part / "node_modules").mkdir(parents=True)
            with mock.patch.object(check_fast, "ROOT", root):
                return check_fast.installs_of(plan(*paths, exists=lambda _: True))

    def test_what_the_frameworks_lock_installed_is_checked_each_time(self):
        for path in ["framework/lib/organisation.mjs", "cli/go/aweb/cmd/aweb/main.go"]:
            with self.subTest(path=path):
                install, check = self.installs(path, installed=False)
                self.assertEqual(install[:4], ["npm", "--prefix", "framework", "ci"])
                self.assertEqual(check, self.CHECK)
                self.assertEqual(self.installs(path, installed=True), [self.CHECK])

    def test_a_change_that_does_not_run_the_framework_installs_nothing_of_it(self):
        self.assertEqual(self.installs("docs/contributing.md", installed=False), [])


if __name__ == "__main__":
    unittest.main()
