"""The user-path stage states its coverage on the new track and owns its stack."""

import json
import os
import signal
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.parse
import importlib.util

from fixture_repo import run_fixture

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "user_paths_result", ROOT / "scripts/e2e/user_paths_result.py"
)
result_model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(result_model)


def load(name):
    """A lane module, imported as the stage runs it, beside its siblings."""
    sys.path.insert(0, str(ROOT / "scripts/e2e"))
    try:
        module_spec = importlib.util.spec_from_file_location(
            name, ROOT / f"scripts/e2e/{name}.py"
        )
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(ROOT / "scripts/e2e"))


class UserPathsAdmission(unittest.TestCase):
    def test_missing_prepared_runtime_fails_without_allocating_or_fetching(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bind = root / "bind"
            bind.mkdir()
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith(("USER_PATHS_", "CANDIDATE_GATE_IMAGE"))
            }
            env.update(
                USER_PATHS_EVIDENCE=str(root / "evidence"),
                AWEB_DOCKER_BIND_ROOT=str(bind),
            )
            result = run_fixture(
                ["python3", str(ROOT / "scripts/e2e/user_paths_stack.py")],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "infrastructure prerequisite failed; no pull or retry attempted",
                result.stderr,
            )
            self.assertEqual(list(bind.iterdir()), [])
            self.assertTrue((root / "evidence/infrastructure.json").is_file())
            report = json.loads((root / "evidence/qualification.json").read_text())
            # A stack that never started is not a passing lane, even with no cases.
            self.assertEqual(report["status"], "FAILED")
            self.assertEqual(report["covered_user_paths"], [])
            # Every pending user path is named, and the lane says it covers none.
            self.assertEqual(
                report["pending_through_aweb"], result_model.PENDING_THROUGH_AWEB
            )
            for path in result_model.PENDING_THROUGH_AWEB:
                self.assertIn(f"pending through aweb: {path}\n", result.stdout)
            self.assertIn(result_model.COVERAGE_SUMMARY, result.stdout)
            self.assertEqual(
                (root / "evidence/coverage-summary.txt").read_text(),
                result_model.COVERAGE_SUMMARY + "\n",
            )

    def test_the_lane_passes_only_a_started_cleaned_timely_complete_run(self):
        model = result_model
        self.assertEqual(
            model.REQUIRED_CASES,
            [
                *model.HARNESS_CASES,
                "aweb/workspace/connect-and-status",
                "aweb/id-create/in-a-prepared-namespace",
                "aweb/id-create/refused-before-the-record",
                "aweb/init/unsupported-zero-effects",
                "aweb/encryption-key/setup",
                "aweb/encryption-key/rotate",
                "aweb/encryption-key/show",
            ],
        )
        build = dict(case="aweb/version/head-build", status="PASSED")
        paths = [
            dict(case=name, status="PASSED")
            for name in model.REQUIRED_CASES
            if name not in model.HARNESS_CASES
        ]
        complete = [build, *paths]
        passed = model.qualification(complete, 100, [], stack_started=True)
        self.assertEqual(passed["status"], "PASSED")
        # Build checks are the lane's own; only actual command paths are coverage.
        self.assertEqual(passed["covered_user_paths"], [row["case"] for row in paths])
        self.assertTrue(
            passed["coverage_summary"].startswith(
                f"covers {len(paths)} one-organisation user paths"
            )
        )
        self.assertEqual(passed["pending_through_aweb"], model.PENDING_THROUGH_AWEB)
        for name in model.REQUIRED_CASES:
            missing = [row for row in complete if row["case"] != name]
            self.assertEqual(
                model.qualification(missing, 100, [], stack_started=True)["status"],
                "FAILED",
                name,
            )
        for failing in (
            model.qualification(complete, 100, [], stack_started=False),
            model.qualification(
                [build, *[dict(row, status="FAILED") for row in paths]],
                100,
                [],
                stack_started=True,
            ),
            model.qualification([*complete, paths[0]], 100, [], stack_started=True),
            model.qualification(complete, 600, [], stack_started=True),
            model.qualification(
                complete, 100, ["owned resource remains"], stack_started=True
            ),
        ):
            self.assertEqual(failing["status"], "FAILED")
        # Nothing run is nothing covered, and the summary says so plainly.
        none = model.qualification([], 100, [], stack_started=False)
        self.assertEqual(none["covered_user_paths"], [])
        self.assertEqual(none["coverage_summary"], model.COVERAGE_SUMMARY)

    def test_only_a_declared_case_from_a_clean_invocation_counts(self):
        model = result_model
        complete = [dict(case=name, status="PASSED") for name in model.REQUIRED_CASES]
        self.assertEqual(
            model.qualification(complete, 100, [], stack_started=True)["status"],
            "PASSED",
        )
        stray = dict(case="aweb/undeclared/case", status="PASSED")
        # The complete required set passes, so each failure below is its own.
        baseline = model.qualification(complete, 100, [], stack_started=True)
        self.assertEqual(baseline["status"], "PASSED")
        # A case nobody declared is never coverage, and it fails the lane.
        undeclared = model.qualification(
            [*complete, stray], 100, [], stack_started=True
        )
        self.assertEqual(undeclared["status"], "FAILED")
        self.assertEqual(undeclared["missing_cases"], [])
        self.assertEqual(undeclared["undeclared_cases"], ["aweb/undeclared/case"])
        self.assertNotIn("aweb/undeclared/case", undeclared["covered_user_paths"])
        # Passing results from an invocation that failed credit nothing.
        crashed = model.qualification(
            complete, 100, [], stack_started=True, invocation_failed=True
        )
        self.assertEqual(crashed["status"], "FAILED")
        self.assertEqual(crashed["missing_cases"], [])
        self.assertEqual(crashed["covered_user_paths"], [])
        self.assertEqual(crashed["coverage_summary"], model.COVERAGE_SUMMARY)

    def test_the_concluded_run_rewrites_its_summary_and_ignores_old_results(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            (evidence / "aweb").mkdir(parents=True)
            # Results a previous invocation left in the same evidence directory.
            (evidence / "aweb/results.json").write_text(
                json.dumps(
                    dict(
                        outcomes=[
                            dict(case=name, status="PASSED")
                            for name in result_model.REQUIRED_CASES
                        ]
                    )
                )
            )
            stack = self.stack_module(directory, evidence)
            stack.begin()
            self.assertFalse((evidence / "aweb").exists())
            # This invocation's own results, written by its runner.
            (evidence / "aweb").mkdir()
            (evidence / "aweb/results.json").write_text(
                json.dumps(
                    dict(
                        outcomes=[
                            dict(case=name, status="PASSED")
                            for name in result_model.REQUIRED_CASES
                        ]
                    )
                )
            )
            result = stack.conclude(
                100, [], stack_started=True, invocation_failed=False
            )
            self.assertEqual(result["status"], "PASSED")
            self.assertEqual(
                (evidence / "coverage-summary.txt").read_text(),
                result["coverage_summary"] + "\n",
            )
            self.assertNotEqual(
                result["coverage_summary"], result_model.COVERAGE_SUMMARY
            )
            self.assertEqual(
                json.loads((evidence / "qualification.json").read_text()), result
            )

    def stack_module(self, directory, evidence):
        env = dict(
            USER_PATHS_EVIDENCE=str(evidence),
            AWEB_DOCKER_BIND_ROOT=directory,
            AWEB_BIN="/unused",
        )
        saved = {key: os.environ.get(key) for key in env}
        os.environ.update(env)
        try:
            return load("user_paths_stack")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_the_server_origin_is_one_a_team_server_record_may_name(self):
        # AWID accepts plain http in a team server record only for loopback
        # hosts, which include any name under .localhost.
        with tempfile.TemporaryDirectory() as directory:
            env = dict(
                USER_PATHS_EVIDENCE=str(Path(directory) / "evidence"),
                AWEB_DOCKER_BIND_ROOT=directory,
                AWEB_BIN="/unused",
            )
            saved = {key: os.environ.get(key) for key in env}
            os.environ.update(env)
            try:
                stack = load("user_paths_stack")
                cases = load("user_paths_aweb")
            finally:
                for key, value in saved.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
            stack.LOCAL_IMAGES.update(
                runtime="runtime", postgres="postgres", redis="redis"
            )
            server = stack.configuration()["services"]["server"]
        origin = server["environment"]["AWEB_PUBLIC_ORIGIN"]
        self.assertEqual(origin, cases.SERVICE)
        host = urllib.parse.urlsplit(origin).hostname
        self.assertTrue(host.endswith(".localhost"), host)
        self.assertIn(host, server["networks"]["default"]["aliases"])

    def test_user_path_failure_reports_failed_stage_and_runs_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make = root / "make"
            make.write_text(
                '#!/bin/bash\nprintf "%s\\n" "$1" >> "$CALLS"\n[[ "$1" != e2e-user-paths ]] || exit 86\n'
            )
            make.chmod(0o755)
            # This isolated stage test models a completed host preflight.
            (root / "host-published-port.log").write_text(
                "fixture host publication PASS\n"
            )
            result = run_fixture(
                [
                    "bash",
                    str(ROOT / "scripts/candidate-suite.sh"),
                    "checks user-paths unit",
                ],
                env=dict(
                    os.environ,
                    PATH=f"{root}:{os.environ['PATH']}",
                    CALLS=str(root / "calls"),
                    CANDIDATE_LOG_DIR=str(root),
                ),
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 86, result.stdout + result.stderr)
            self.assertIn("_candidate-unit-suites", (root / "calls").read_text())
            summary = (root / "summary.tsv").read_text()
            self.assertIn("checks\tPASSED", summary)
            self.assertIn("user-paths\tFAILED", summary)
            self.assertIn("unit\tPASSED", summary)

    def test_passing_stage_summary_carries_the_stage_coverage_statement(self):
        covered = result_model.coverage_summary(["aweb/workspace/connect-and-status"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make = root / "make"
            make.write_text(
                '#!/bin/bash\nmkdir -p "$CANDIDATE_LOG_DIR/user-paths"\n'
                f'printf "%s\\n" "{covered}" > "$CANDIDATE_LOG_DIR/user-paths/coverage-summary.txt"\n'
            )
            make.chmod(0o755)
            result = run_fixture(
                ["bash", str(ROOT / "scripts/candidate-suite.sh"), "user-paths"],
                env=dict(
                    os.environ,
                    PATH=f"{root}:{os.environ['PATH']}",
                    CANDIDATE_LOG_DIR=str(root),
                ),
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            row = (root / "summary.tsv").read_text().splitlines()[-1].split("\t")
            self.assertEqual(row[:2], ["user-paths", "PASSED"])
            self.assertEqual(row[-1], covered)
            # The line a reused pass replays (see the ledger-reuse test).
            self.assertIn(f"user-paths coverage: {covered}\n", result.stdout)

    def test_a_reused_user_paths_pass_replays_its_coverage_statement(self):
        covered = result_model.coverage_summary(["aweb/workspace/connect-and-status"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stage_log = root / "user-paths.log"
            stage_log.write_text(
                "".join(
                    f"pending through aweb: {path}\n"
                    for path in result_model.PENDING_THROUGH_AWEB
                )
                + result_model.COVERAGE_SUMMARY
                + "\n"
                + f"user-paths PASSED; {covered}\n"
            )
            ledger = root / "ledger.tsv"
            ledger.write_text(
                "\t".join(
                    ["tree-inputs", "user-paths", "passed", "-", "-", str(stage_log)]
                )
                + "\n"
            )
            gate = (ROOT / "scripts/candidate-docker-gate.sh").read_text()
            lookup = gate[gate.index("recorded() {") : gate.index("run_candidate() {")]
            result = subprocess.run(
                ["bash", "-ec", lookup + "\nexit 99"],
                env=dict(
                    os.environ,
                    TREE="b" * 40,
                    KEY="tree-inputs",
                    LEDGER=str(ledger),
                    CANDIDATE_STAGES="static checks user-paths unit artifacts integration",
                    REQUESTED="user-paths unit",
                ),
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 99, result.stderr)
        self.assertIn("already passed user-paths", result.stdout)
        # The reused proof states what it covered, in the line a fresh run
        # prints, and what is pending; never the start-of-run line.
        self.assertIn(f"user-paths coverage: {covered}\n", result.stdout)
        for path in result_model.PENDING_THROUGH_AWEB:
            self.assertIn(f"pending through aweb: {path}\n", result.stdout)
        self.assertNotIn(result_model.COVERAGE_SUMMARY + "\n", result.stdout)

    def test_a_runner_interrupted_after_writing_results_credits_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            os.environ["USER_PATHS_RUNTIME_IMAGE"] = "runtime-ref"
            try:
                stack = self.stack_module(directory, evidence)
            finally:
                os.environ.pop("USER_PATHS_RUNTIME_IMAGE")
            labels = {
                "aweb.user-paths-ready": "1",
                "aweb.user-paths-source-tree": "tree",
            }

            def run(*args, capture=False, timeout=None):
                if args[:3] == ("docker", "image", "inspect"):
                    out = json.dumps([dict(Id="id", Config=dict(Labels=labels))])
                elif args[:2] == ("git", "rev-parse"):
                    out = "tree" if args[2] == "HEAD^{tree}" else "sha"
                elif args[:2] == ("docker", "compose") and "exec" in args:
                    # The runner finishes and records every case as passing,
                    # then the invocation is interrupted before it returns.
                    results = stack.WORK / "aweb/results.json"
                    results.parent.mkdir(parents=True, exist_ok=True)
                    results.write_text(
                        json.dumps(
                            dict(
                                outcomes=[
                                    dict(case=name, status="PASSED")
                                    for name in result_model.REQUIRED_CASES
                                ]
                            )
                        )
                    )
                    raise InterruptedError("user-paths interrupted by signal 15")
                else:
                    out = ""
                return subprocess.CompletedProcess(args, 0, out, "")

            stack.run = run
            stack.start_stack = lambda: None
            stack.prepare_container_inputs = lambda: None
            handlers = {
                number: signal.getsignal(number)
                for number in (signal.SIGTERM, signal.SIGINT)
            }
            try:
                with self.assertRaises(InterruptedError):
                    stack.main()
            finally:
                for number, handler in handlers.items():
                    signal.signal(number, handler)
            report = json.loads((evidence / "qualification.json").read_text())
            self.assertEqual(report["status"], "FAILED")
            self.assertTrue(report["invocation_failed"])
            self.assertEqual(report["covered_user_paths"], [])
            self.assertEqual(
                (evidence / "coverage-summary.txt").read_text(),
                result_model.COVERAGE_SUMMARY + "\n",
            )

    def test_the_case_runner_runs_exactly_the_declared_cases(self):
        saved = os.environ.get("AWEB_BIN")
        os.environ["AWEB_BIN"] = "/unused"
        try:
            runner = load("user_paths_aweb")
        finally:
            if saved is None:
                os.environ.pop("AWEB_BIN")
            else:
                os.environ["AWEB_BIN"] = saved
        self.assertEqual(list(runner.CASES), result_model.REQUIRED_CASES)

    def test_the_case_runner_defines_each_helper_once(self):
        # Cases from different heads share one module: a second definition of a
        # name silently replaces the first for every caller.
        import ast

        tree = ast.parse((ROOT / "scripts/e2e/user_paths_aweb.py").read_text())
        names = [
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        self.assertEqual(sorted({name for name in names if names.count(name) > 1}), [])

    def test_the_home_snapshots_read_a_real_home(self):
        saved = os.environ.get("AWEB_BIN")
        os.environ["AWEB_BIN"] = "/unused"
        try:
            runner = load("user_paths_aweb")
        finally:
            if saved is None:
                os.environ.pop("AWEB_BIN")
            else:
                os.environ["AWEB_BIN"] = saved
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / "controllers").mkdir()
            (home / "controllers/example.test.key").write_bytes(b"key")
            (home / "identity.yaml").write_text("did: x\n")
            # The identity-create cases compare a home's exact bytes by path.
            self.assertEqual(
                runner.home_bytes(str(home)),
                {"controllers/example.test.key": b"key", "identity.yaml": b"did: x\n"},
            )
            # The encryption-key cases compare a member's files by size and time.
            files = runner.home_files({"home": str(home)})
            self.assertEqual(
                sorted(files), ["controllers/example.test.key", "identity.yaml"]
            )
            self.assertEqual(files["controllers/example.test.key"][0], 3)


if __name__ == "__main__":
    unittest.main()
