#!/usr/bin/env python3
"""The pull-request selector (ci_select.py) picks every suite a change can affect, and everything when it cannot
tell."""

import re
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ci_select  # noqa: E402

ALL_CLIENT = ["client"] * 3 + ["awid"] + ["server"] * 7


def suites(paths):
    return [s["suite"] for s in ci_select.client(paths)]


class Selection(unittest.TestCase):
    def test_a_guide_selects_client_ci_and_not_the_framework(self):
        # The server suite globs every docs/**/*.md (test_e2ee_language_guardrails) and reads contract documents by
        # path; Client CI's shards run together.
        paths = ["docs/own-domain-install.md"]
        self.assertEqual(suites(paths), ALL_CLIENT)
        self.assertFalse(ci_select.framework(paths))

    def test_a_server_or_awid_change_selects_client_ci_and_not_the_framework(self):
        for path in (
            "server/src/aweb/x.py",
            "server/uv.lock",
            "awid/src/awid/x.py",
            "key-holder/x.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites([path]), ALL_CLIENT)
                self.assertFalse(ci_select.framework([path]))

    def test_inputs_one_suite_reads_from_another_s_tree_select_both(self):
        cases = {
            # The client suite loads it (cli/go/aweb/cmd/aweb/registry_reads_test.go).
            "framework/oats-package/capabilities/aweb-messaging/lib/seat-start.mjs": (
                ALL_CLIENT,
                True,
            ),
            # Framework CI's development pair builds the native client (scripts/build-aweb-dev-pair.sh).
            "cli/go/aweb/cmd/aweb/wake_service.go": (ALL_CLIENT, True),
            # Framework CI's bundle conformance reads it (scripts/test-framework-bundle.mjs).
            "docs/vectors/framework-bundle-digest-v1.json": (ALL_CLIENT, True),
            # The native client's real stack runs the frozen server project (stack_test.go).
            "server/uv.lock": (ALL_CLIENT, False),
        }
        for path, (client, framework) in cases.items():
            with self.subTest(path=path):
                self.assertEqual(suites([path]), client)
                self.assertEqual(ci_select.framework([path]), framework)

    def test_a_framework_script_selects_the_framework_alone(self):
        paths = ["scripts/install-aweb.sh", "scripts/test-framework-bundle.mjs"]
        self.assertEqual(suites(paths), [])
        self.assertTrue(ci_select.framework(paths))

    def test_a_workflow_or_the_selector_selects_everything(self):
        for path in (
            ".github/workflows/client.yml",
            ".github/workflows/wake-service.yml",
            "scripts/ci_select.py",
            "scripts/test_ci_select.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites(["changelog/x.md", path]), ALL_CLIENT)
                self.assertTrue(ci_select.framework(["changelog/x.md", path]))

    def test_a_path_no_list_names_selects_everything(self):
        for path in (
            "Makefile",
            "scripts/e2e/installed_world.py",
            "cli/tests/x.sh",
            "README.md",
            "skills/x.md",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites([path]), ALL_CLIENT)
                self.assertTrue(ci_select.framework([path]))

    def test_a_tree_some_suite_reads_is_not_read_by_none(self):
        # scripts/e2e: the server suite reads its compose files; scripts/vm-gate: scripts/test-egress reads its
        # budget. Neither is in READ_BY_NONE, so each runs everything.
        for path in (
            "scripts/e2e/folio-wakes.compose.yml",
            "scripts/vm-gate/vm_gate/budget.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites([path]), ALL_CLIENT)
                self.assertTrue(ci_select.framework([path]))

    def test_a_release_note_or_a_knowledge_base_selects_nothing(self):
        paths = ["changelog/adyx-1-x.md", "knowledge/aweb-expert/concepts/x.md"]
        self.assertEqual(suites(paths), [])
        self.assertFalse(ci_select.framework(paths))

    def test_a_prefix_is_a_whole_path_component(self):
        self.assertEqual(
            suites(["awid-tools/x"]), ALL_CLIENT
        )  # not "awid": unnamed, so everything
        self.assertTrue(ci_select.framework(["changelogs/x"]))

    def test_no_change_selects_nothing(self):
        self.assertEqual(suites([]), [])
        self.assertFalse(ci_select.framework([]))


class TheWorkflowsAgree(unittest.TestCase):
    """Each list holds at least what the push runs select on, and the shards are the workflow's own."""

    def workflow(self, name):
        return (HERE.parent / ".github/workflows" / name).read_text()

    def test_client_ci_reads_every_push_list_and_runs_its_shards(self):
        found = re.findall(
            r"if touches ([^;]+); then shards (\w+) (\d+); fi",
            self.workflow("client.yml"),
        )
        self.assertEqual(
            [(suite, int(of)) for _, suite, of in found], ci_select.CLIENT_SHARDS
        )
        for rule, _, _ in found:
            for path in rule.split():
                with self.subTest(path=path):
                    self.assertTrue(ci_select.under(path, ci_select.CLIENT_CI))

    def test_framework_ci_reads_its_push_list(self):
        text = self.workflow("framework.yml")
        block = re.search(r'git diff --name-only[^\n]*-- \\\n(.*?)\)"', text, re.S)
        self.assertIsNotNone(block)
        listed = [
            p
            for p in block.group(1).replace("\\", " ").split()
            if not p.startswith(".github/")
        ]
        self.assertTrue(listed)
        for path in listed:
            with self.subTest(path=path):
                self.assertTrue(ci_select.under(path, ci_select.FRAMEWORK))


class CommandLine(unittest.TestCase):
    def run_it(self, which, stdin):
        return subprocess.run(
            [sys.executable, str(HERE / "ci_select.py"), which],
            input=stdin,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def test_it_prints_what_the_workflows_read(self):
        self.assertEqual(self.run_it("client", "changelog/a.md\n"), "[]")
        self.assertEqual(self.run_it("client", "docs/a.md\n").count('"suite"'), 11)
        self.assertEqual(self.run_it("framework", "docs/a.md\n"), "false")
        self.assertEqual(self.run_it("framework", ".github/workflows/x.yml\n"), "true")


if __name__ == "__main__":
    unittest.main()
