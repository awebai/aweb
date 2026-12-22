"""The gate's one-case selection (AWEB_GATE_INSTALLED_CASE): admitted by the wrapper before any build, in the
ledger key, and noted on every row it records, so it never stands for the whole installed-journeys lane."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = (ROOT / "scripts/candidate-docker-gate.sh").read_text(encoding="utf-8")
BEGIN = "# One installed case alone"
END = "# The budget (GATE_CPUS"
NOTE = "case k alone; not the installed lane"


def bash(script, **environ):
    clean = {
        k: v for k, v in os.environ.items() if not k.startswith(("AWEB_", "GATE_"))
    }
    return subprocess.run(
        ["bash", "-c", "set -euo pipefail\n" + script],
        env={**clean, **environ},
        text=True,
        capture_output=True,
        timeout=60,
    )


class NamedStage(unittest.TestCase):
    """The complete gate does not run installed-journeys, which needs a pair; naming it does."""

    def test_only_naming_it_requests_it(self):
        request = WRAPPER.split('CANDIDATE_STAGES="', 1)[1].split("if [[ -z", 1)[0]
        loop = WRAPPER.split("for stage in $REQUESTED; do\n", 1)[1].split("\n", 1)[0]
        for named, export, expected in (
            ("", "", "static checks user-paths unit artifacts integration"),
            ("installed-journeys", "", "installed-journeys"),
            ("installed", "", None),
            ("installed-journeys", "/fixture/image-export", "artifacts"),
        ):
            with self.subTest(named=named, export=bool(export)):
                done = bash(
                    'refuse() { echo "refused: $*" >&2; exit 2; }\nCANDIDATE_STAGES="'
                    + request
                    + f"for stage in $REQUESTED; do\n{loop}\ndone\n"
                    + 'printf %s "$REQUESTED"',
                    AWEB_CANDIDATE_STAGES=named,
                    server_image_out=export,
                )
                if expected is None:
                    self.assertEqual(done.returncode, 2, done.stdout)
                else:
                    self.assertEqual(
                        (done.returncode, done.stdout), (0, expected), done.stderr
                    )

    def test_naming_it_without_a_pair_is_refused_before_the_ledger_is_read(self):
        begin = WRAPPER.index("# A delivered installed pair is a gate input")
        self.assertLess(begin, WRAPPER.index('KEY="$TREE-'))
        block = WRAPPER[begin:].split("\nfi\n", 1)[0] + "\nfi\n"
        for requested, code in (
            ("installed-journeys", 2),
            ("static installed-journeys", 2),
            ("static checks", 0),
        ):
            with self.subTest(requested=requested):
                done = bash(
                    'refuse() { echo "refused: $*" >&2; exit 2; }\nexternal_inputs=""\n'
                    + block,
                    ROOT=str(ROOT),
                    REQUESTED=requested,
                )
                self.assertEqual(done.returncode, code, done.stderr)

    def test_the_suite_declares_the_wrapper_s_stages_and_run_with_none_leaves_it_out(
        self,
    ):
        suite = (ROOT / "scripts/candidate-suite.sh").read_text(encoding="utf-8")

        def declared(text, name):
            return re.findall(rf'^{name}="([^"$]*)"$', text, flags=re.MULTILINE)

        for wrapper, name in (
            ("CANDIDATE_STAGES", "all_stages"),
            ("NAMED_STAGES", "named_stages"),
        ):
            stages = declared(suite, name)
            self.assertEqual(len(stages), 1, name)
            self.assertEqual(stages, declared(WRAPPER, wrapper))
        self.assertEqual(declared(suite, "named_stages"), ["installed-journeys"])
        self.assertIn('\nrequested="${1:-$all_stages}"\n', suite)


class Admission(unittest.TestCase):
    def admit(self, requested="installed-journeys", **environ):
        block = WRAPPER.split(BEGIN, 1)[1].split("\nfi\n", 1)[0] + "\nfi\n"
        return bash(
            'refuse() { echo "refused: $*" >&2; exit 2; }\nexternal_inputs=""\n#'
            + block
            + 'printf "%s|%s" "$external_inputs" "$stage_note"',
            ROOT=str(ROOT),
            REQUESTED=requested,
            **environ,
        )

    def test_a_named_case_is_in_the_key_and_noted(self):
        done = self.admit(AWEB_GATE_INSTALLED_CASE="k")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, f"INSTALLED_CASE=k\n|{NOTE}")

    def test_no_selection_changes_nothing(self):
        done = self.admit(requested="static checks")
        self.assertEqual((done.returncode, done.stdout), (0, "|"), done.stderr)

    def test_an_unknown_empty_or_malformed_case_is_refused(self):
        for case in ("", "z", "k c", "K", "k\nc"):
            with self.subTest(case=case):
                done = self.admit(AWEB_GATE_INSTALLED_CASE=case)
                self.assertEqual(done.returncode, 2)
                self.assertIn("refused:", done.stderr)

    def test_a_case_goes_with_the_installed_lane_alone(self):
        for requested in ("static installed-journeys", "static", "checks"):
            with self.subTest(requested=requested):
                done = self.admit(requested, AWEB_GATE_INSTALLED_CASE="k")
                self.assertEqual(done.returncode, 2)

    def test_it_is_admitted_before_the_ledger_is_read_and_before_any_build(self):
        begin = WRAPPER.index(BEGIN)
        self.assertLess(begin, WRAPPER.index('KEY="$TREE-'))
        self.assertLess(begin, WRAPPER.index("run_candidate() {"))

    def test_the_lanes_runner_gets_the_case(self):
        runner = WRAPPER.split("run_lane() {", 1)[1].split("docker run", 1)[0]
        for case, expected in (("k", "-e AWEB_GATE_INSTALLED_CASE=k"), (None, "")):
            block = runner.split("local -a pair_args=()", 1)[1]
            block = block.rsplit("printf 'runner", 1)[0]
            environ = {} if case is None else {"AWEB_GATE_INSTALLED_CASE": case}
            done = bash(
                "pair_args=()\nlane=installed-journeys\ninstalled_pair=\n"
                + block
                + 'printf "%s" "${pair_args[*]-}"',
                **environ,
            )
            self.assertEqual((done.returncode, done.stdout), (0, expected), done.stderr)


class SelfTests(unittest.TestCase):
    """A focused run's selector reaches the gate run, never the wrapper self-tests that run before it in
    test-candidate-ledger: they start gates of their own, which would refuse it (Dispatch, Merak, 0c535207)."""

    def recipe(self, target, **environ):
        clean = {
            k: v for k, v in os.environ.items() if not k.startswith(("AWEB_", "GATE_"))
        }
        made = subprocess.run(
            ["make", "-n", "-C", str(ROOT), target],
            env={**clean, **environ},
            text=True,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(made.returncode, 0, made.stderr)
        return made.stdout.splitlines()

    def test_every_self_test_runs_without_the_selector(self):
        lines = self.recipe("test-candidate-ledger", AWEB_GATE_INSTALLED_CASE="o")
        tests = [line for line in lines if "python3 scripts/test_" in line]
        self.assertEqual(len(tests), 3)
        for line in tests:
            self.assertTrue(
                line.startswith("env -u AWEB_GATE_INSTALLED_CASE python3 "), line
            )

    def test_the_gate_run_itself_keeps_it(self):
        lines = self.recipe("candidate-gate", AWEB_GATE_INSTALLED_CASE="o")
        gate = [
            line
            for line in lines
            if line.strip() == "bash scripts/candidate-docker-gate.sh"
        ]
        self.assertEqual(len(gate), 1)


class Records(unittest.TestCase):
    def suite(self, exits=0, **environ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            make = root / "make"
            make.write_text(f"#!/bin/sh\nexit {exits}\n")
            make.chmod(0o700)
            bash(
                f"bash {ROOT}/scripts/candidate-suite.sh installed-journeys",
                PATH=f"{root}{os.pathsep}{os.environ['PATH']}",
                CANDIDATE_LOG_DIR=str(root),
                **environ,
            )
            return [
                line.split("\t")
                for line in (root / "summary.tsv").read_text().splitlines()
            ]

    def test_the_summarys_target_and_stage_rows_say_it_was_one_case(self):
        target, stage = self.suite(AWEB_GATE_INSTALLED_CASE="k")
        self.assertEqual(
            (target[0], target[1]),
            ("installed-journeys/e2e-installed-journeys", "PASSED"),
        )
        self.assertEqual((target[4], stage[4]), (NOTE, NOTE))

    def test_a_failed_case_keeps_its_exit_and_the_note(self):
        target, stage = self.suite(exits=3, AWEB_GATE_INSTALLED_CASE="k")
        self.assertEqual((target[1], stage[1]), ("FAILED", "FAILED"))
        self.assertIn("exit 3", target[4])
        self.assertIn(NOTE, target[4])

    def test_without_a_selection_the_rows_are_unchanged(self):
        target, stage = self.suite()
        self.assertEqual((target[4], stage[4]), ("", ""))

    def test_the_ledgers_stage_row_carries_the_note(self):
        for note in (NOTE, ""):
            with tempfile.TemporaryDirectory() as temporary:
                log = Path(temporary)
                (log / "summary.tsv").write_text("")
                done = bash(
                    f"source {ROOT}/scripts/candidate-record.sh\nfinished=now\n"
                    f'commit_passed_stage installed-journeys stage.log "$LOG_DIR"\ncat "$LEDGER"',
                    LOG_DIR=str(log),
                    LEDGER=str(log / "ledger"),
                    KEY="key",
                    SOURCE_SHA="sha",
                    OWNER="o",
                    started="t",
                    pending="installed-journeys",
                    stage_note=note,
                )
                self.assertEqual(done.returncode, 0, done.stderr)
                fields = done.stdout.rstrip("\n").split("\t")
                self.assertEqual(
                    (fields[1], fields[2], fields[9]),
                    ("installed-journeys", "passed", note),
                )


if __name__ == "__main__":
    unittest.main()
