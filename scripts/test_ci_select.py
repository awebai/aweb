#!/usr/bin/env python3
"""The pull-request selector (ci_select.py) picks the suites a change reads, and everything when it cannot tell."""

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
    def test_a_guide_selects_no_client_awid_or_framework_shard(self):
        # Every docs/**/*.md is read by the server suite (test_e2ee_language_guardrails globs them, and its
        # contract tests read documents by path), so a document change runs the server's shards and nothing else.
        paths = ["docs/own-domain-install.md", "docs/own-servers-install.md"]
        self.assertEqual(suites(paths), ["server"] * 7)
        self.assertFalse(ci_select.framework(paths))

    def test_a_cli_change_selects_the_client_shards_alone(self):
        paths = ["cli/go/aweb/cmd/aweb/team_invite.go"]
        self.assertEqual(suites(paths), ["client"] * 3)
        self.assertFalse(ci_select.framework(paths))

    def test_a_framework_change_selects_the_framework_alone(self):
        paths = ["framework/lib/org-machine.mjs", "scripts/install-aweb.sh"]
        self.assertEqual(suites(paths), [])
        self.assertTrue(ci_select.framework(paths))

    def test_a_vector_selects_every_suite_that_reads_it(self):
        self.assertEqual(suites(["test-vectors/x.json"]), ALL_CLIENT)
        self.assertEqual(suites(["awid/README.md"]), ["awid"])

    def test_a_workflow_or_the_selector_selects_everything(self):
        for path in (
            ".github/workflows/client.yml",
            ".github/workflows/wake-service.yml",
            "scripts/ci_select.py",
            "scripts/test_ci_select.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites(["docs/x.md", path]), ALL_CLIENT)
                self.assertTrue(ci_select.framework([path]))

    def test_a_path_no_rule_names_selects_everything(self):
        for path in (
            "Makefile",
            "scripts/e2e/installed_world.py",
            "cli/tests/x.sh",
            "README.md",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites([path]), ALL_CLIENT)
                self.assertTrue(ci_select.framework([path]))

    def test_a_prefix_is_a_whole_path_component(self):
        self.assertEqual(
            suites(["awid-tools/x"]), ALL_CLIENT
        )  # not "awid", so unclassified
        self.assertEqual(suites(["docsite/x"]), ALL_CLIENT)

    def test_a_release_note_or_a_knowledge_base_selects_nothing(self):
        paths = ["changelog/adyx-1-x.md", "knowledge/aweb-expert/concepts/x.md"]
        self.assertEqual(suites(paths), [])
        self.assertFalse(ci_select.framework(paths))
        self.assertEqual(suites(paths + ["cli/go/x.go"]), ["client"] * 3)

    def test_a_tree_some_suite_reads_is_not_read_by_none(self):
        # scripts/e2e: the server suite reads its compose files; scripts/vm-gate: scripts/test-egress reads its
        # budget. Neither is in READ_BY_NONE, so each runs everything.
        for path in (
            "scripts/e2e/folio-wakes.compose.yml",
            "scripts/vm-gate/vm_gate/budget.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(suites([path]), ALL_CLIENT)

    def test_no_change_selects_nothing(self):
        self.assertEqual(suites([]), [])
        self.assertFalse(ci_select.framework([]))


class SameRulesAsThePushRuns(unittest.TestCase):
    """The selector's lists are the workflows' own, so the two cannot drift apart unseen."""

    def workflow(self, name):
        return (HERE.parent / ".github/workflows" / name).read_text()

    def test_the_client_rules_match_client_yml_touches(self):
        text = self.workflow("client.yml")
        found = re.findall(r"if touches ([^;]+); then shards (\w+) (\d+); fi", text)
        self.assertEqual(
            [(suite, int(of), rule.split()) for rule, suite, of in found],
            [(suite, of, rule) for suite, of, rule in ci_select.CLIENT_SUITES],
        )

    def test_the_framework_rules_match_framework_yml_changes(self):
        text = self.workflow("framework.yml")
        block = re.search(
            r'git diff --name-only[^\n]*-- \\\n(.*?)\)"', text, re.S
        ).group(1)
        listed = [
            p
            for p in block.replace("\\", " ").split()
            if p != ".github/workflows/framework.yml"
        ]
        self.assertEqual(listed, ci_select.FRAMEWORK)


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
        self.assertEqual(
            self.run_it("client", "docs/a.md\n"),
            "["
            + ",".join(f'{{"suite":"server","shard":{n},"of":7}}' for n in range(1, 8))
            + "]",
        )
        self.assertEqual(self.run_it("client", "\n"), "[]")
        self.assertEqual(self.run_it("framework", "docs/a.md\n"), "false")
        self.assertEqual(self.run_it("framework", ".github/workflows/x.yml\n"), "true")


if __name__ == "__main__":
    unittest.main()
