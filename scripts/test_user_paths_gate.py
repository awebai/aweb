"""The user-path stage states its coverage on the new track and owns its stack."""

import builtins
import json
import os
import time
import shlex
import signal
import symtable
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse
import urllib.error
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
                "aweb/id-team-create/in-a-prepared-namespace",
                "aweb/id-team-create/refused-without-the-controller",
                "aweb/id-team/register-and-set-server",
                "aweb/id-create/local",
                "aweb/id-create/no-address",
                "aweb/init/unsupported-zero-effects",
                "aweb/id-human/init-without-a-terminal",
                "aweb/id-parent/request-as-a-person-without-a-terminal",
                "aweb/encryption-key/setup",
                "aweb/encryption-key/rotate",
                "aweb/encryption-key/show",
                "aweb/mail/show-conversation",
                "aweb/mail/threads",
                "aweb/mail/unread-count",
                "aweb/mail/inbox",
                "aweb/chat/send-and-leave",
                "aweb/chat/send-and-wait",
                "aweb/chat/send",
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
        self.assertEqual(origin, cases.SERVICE_ORIGIN)
        # The API is served under /api, as a hosted service mounts it: the
        # service registers at its origin and members connect to its base.
        self.assertEqual(cases.SERVICE, origin + "/api")
        host = urllib.parse.urlsplit(origin).hostname
        self.assertTrue(host.endswith(".localhost"), host)
        self.assertIn(host, server["networks"]["default"]["aliases"])

    def test_optional_pilot_uses_its_own_database_and_the_existing_network(self):
        with tempfile.TemporaryDirectory() as directory:
            stack = self.stack_module(directory, Path(directory) / "evidence")
            stack.LOCAL_IMAGES.update(
                runtime="runtime", postgres="pg", redis="redis", pilot="pilot-id"
            )
            stack.PILOT_REF = None
            baseline = stack.configuration("dns-ip")
            stack.PILOT_REF = "pilot-id"
            configured = stack.configuration("dns-ip")
            services = configured["services"]
            for name, service in baseline["services"].items():
                self.assertEqual(service, services[name], name)
            self.assertEqual(configured["networks"], {"default": {"internal": True}})
            for service in services.values():
                self.assertNotIn("ports", service)
            web, job = services["pilot"], services["pilot-migrate"]
            self.assertEqual(web["image"], job["image"])
            self.assertNotIn("command", web)
            self.assertEqual(job["command"], ["migrate"])
            self.assertEqual(
                job["environment"],
                {
                    "AWEB_CLOUD_DATABASE_URL": "postgresql://aweb:disposable@postgres:5432/pilot"
                },
            )
            self.assertEqual(
                web["environment"]["AWEB_CLOUD_REDIS_URL"], "redis://redis:6379/2"
            )
            self.assertEqual(
                web["environment"]["AWEB_CLOUD_RUN_STARTUP_MIGRATIONS"], "false"
            )
            self.assertEqual(web["dns"], ["dns-ip"])
            self.assertEqual(web["networks"]["default"]["aliases"], ["pilot.localhost"])
            self.assertFalse(
                any(
                    "PRIVATE_KEY" in key or "STORED_KEY" in key
                    for key in web["environment"]
                )
            )
            stack.prepare_container_inputs()
            self.assertIn(
                "CREATE DATABASE pilot;", (stack.WORK / "init.sql").read_text()
            )

    def test_pilot_migrates_once_before_serve_and_refuses_bad_reports(self):
        for fault in (None, "read_only", "pending", "git_sha", "modified", "migrate"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                stack = self.stack_module(directory, Path(directory) / "evidence")
                stack.LOCAL_IMAGES.update(
                    runtime="runtime", postgres="pg", redis="redis", pilot="pilot-id"
                )
                stack.PILOT_REF = "pilot-id"
                stack.PILOT_SHA = "a" * 40
                stack.prepare_container_inputs()
                calls = []

                def compose(*args, **kwargs):
                    calls.append(args)
                    if "pending" in args:
                        before = sum("pending" in call for call in calls) == 1
                        report = dict(
                            git_sha=stack.PILOT_SHA,
                            read_only=True,
                            pending=4 if before else 0,
                            modules={"aweb-cloud": dict(modified=[], unknown=[])},
                        )
                        if fault == "modified":
                            report["modules"]["aweb-cloud"]["modified"] = [
                                "changed.sql"
                            ]
                        elif fault in ("read_only", "pending", "git_sha"):
                            report[fault] = False if fault == "read_only" else "wrong"
                        return subprocess.CompletedProcess(
                            args, 0, stdout=json.dumps(report)
                        )
                    if fault == "migrate" and args[-1] == "pilot-migrate":
                        raise subprocess.CalledProcessError(1, args)
                    return subprocess.CompletedProcess(args, 0, stdout="container-id")

                stack.compose = compose
                stack.run = lambda *args, **kwargs: subprocess.CompletedProcess(
                    args, 0, stdout="dns-ip"
                )
                stack.wait_ready = lambda: None
                if fault:
                    with self.assertRaises(
                        (AssertionError, subprocess.CalledProcessError)
                    ):
                        stack.start_stack()
                    self.assertFalse(
                        any(call[0] == "up" and "pilot" in call for call in calls)
                    )
                else:
                    stack.start_stack()
                    job = (
                        "run",
                        "--rm",
                        "--no-deps",
                        "--pull",
                        "never",
                        "pilot-migrate",
                    )
                    self.assertEqual(calls.count(job), 1)
                    self.assertLess(
                        calls.index(job),
                        calls.index(("up", "--pull", "never", "-d", "pilot")),
                    )
                    self.assertEqual(
                        json.loads(
                            (stack.EVIDENCE / "pilot-migrations-after.json").read_text()
                        )["pending"],
                        0,
                    )

    def test_pilot_probe_checks_both_commits_the_mount_and_authentication(self):
        # Execute the actual in-client probe against controlled HTTP responses;
        # each independent wrong response must turn its otherwise valid run red.
        for fault in (
            None,
            "git_sha",
            "aweb_commit",
            "database",
            "redis",
            "migrations_pending",
            "/api/health",
            "auth",
        ):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                stack = self.stack_module(directory, Path(directory) / "evidence")
                stack.PILOT_SHA, stack.PILOT_AWEB_SHA = "a" * 40, "b" * 40
                invocation = []
                stack.compose = lambda *args: invocation.extend(args)
                stack.wait_ready()
                probe = invocation[invocation.index("-c") + 1]

                class Response:
                    status = 200

                    def __init__(self, url):
                        self.status = (
                            201
                            if fault == "/api/health" and url.endswith(fault)
                            else 200
                        )

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        pass

                    def read(self):
                        body = dict(
                            git_sha="a" * 40,
                            aweb_commit="b" * 40,
                            database="ok",
                            redis="ok",
                            migrations_pending=0,
                        )
                        if fault in body:
                            body[fault] = "wrong"
                        return json.dumps(body).encode()

                def urlopen(url, **kwargs):
                    if url.endswith("/api/v1/agents") and fault != "auth":
                        raise urllib.error.HTTPError(url, 401, "unauthorized", {}, None)
                    return Response(url)

                with (
                    patch("urllib.request.urlopen", urlopen),
                    patch.object(sys, "argv", ["-c", "a" * 40, "b" * 40]),
                ):
                    if fault:
                        with self.assertRaises(AssertionError):
                            exec(compile(probe, "pilot-probe", "exec"), {})
                    else:
                        exec(compile(probe, "pilot-probe", "exec"), {})

    def test_pilot_image_revision_is_admitted_before_any_service_is_created(self):
        for revision in ("a" * 40, "wrong"):
            with (
                self.subTest(revision=revision),
                tempfile.TemporaryDirectory() as directory,
            ):
                stack = self.stack_module(directory, Path(directory) / "evidence")
                stack.PILOT_REF, stack.PILOT_SHA, stack.PILOT_AWEB_SHA = (
                    "pilot-id",
                    "a" * 40,
                    "b" * 40,
                )
                stack.RUNTIME_REF = "runtime"
                calls = []

                def run(*args, **kwargs):
                    if args[:3] == ("docker", "image", "inspect"):
                        labels = {
                            "aweb.user-paths-ready": "1",
                            "aweb.user-paths-source-tree": "tree",
                            "org.opencontainers.image.revision": revision,
                        }
                        output = json.dumps(
                            [dict(Id=args[-1], Config=dict(Labels=labels))]
                        )
                    else:
                        output = "tree" if args[:2] == ("git", "rev-parse") else ""
                    return subprocess.CompletedProcess(args, 0, stdout=output)

                stack.run = run
                stack.compose = lambda *args, **kwargs: (
                    calls.append(args)
                    or subprocess.CompletedProcess(args, 0, stdout="")
                )
                stack.prepare_container_inputs = lambda: None

                def stop_at_setup():
                    raise LookupError("admitted; stopping before Docker")

                stack.start_stack = stop_at_setup
                with patch.object(stack.signal, "signal"):
                    if revision == stack.PILOT_SHA:
                        with self.assertRaisesRegex(LookupError, "admitted"):
                            stack.main()
                        self.assertIn(("down", "-v", "--remove-orphans"), calls)
                        self.assertEqual(
                            json.loads(
                                (stack.EVIDENCE / "local-images.json").read_text()
                            )["pilot"],
                            "pilot-id",
                        )
                    else:
                        with self.assertRaisesRegex(
                            RuntimeError, "pilot image revision differs"
                        ):
                            stack.main()
                        self.assertEqual(calls, [])
                        self.assertFalse(stack.WORK.exists())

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

    def _cases(self, directory):
        """The aweb case module, loaded with the stage environment it reads."""
        env = dict(AWEB_BIN=str(Path(directory) / "aweb"))
        saved = {key: os.environ.get(key) for key in env}
        os.environ.update(env)
        try:
            return load("user_paths_aweb")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def _stub_members(self, cases):
        member = dict(home="/m", team_id="crew:x", alias="member")
        sender = dict(home="/s", team_id="crew:x", alias="sender")
        cases.correspondents = lambda name: (member, sender)
        cases.body_file = lambda body: "/dev/null"
        return member, sender

    def test_chat_send_binds_its_answer_to_the_stored_message(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = self._cases(directory)
            member, sender = self._stub_members(cases)
            rows = [
                dict(
                    message_id="m-start",
                    **{"from": "sender"},
                    body="start",
                    leaving=True,
                ),
                dict(
                    message_id="m-continued",
                    **{"from": "member"},
                    body="continued",
                    leaving=False,
                ),
            ]
            cases.chat_rows = lambda session_id: rows

            def run(continued):
                def aweb(*args, **kwargs):
                    answer = (
                        dict(session_id="s-1")
                        if "send-and-leave" in args
                        else continued
                    )
                    return subprocess.CompletedProcess(args, 0, json.dumps(answer), "")

                cases.aweb = aweb
                return cases.chat_send()

            for answer in ({}, dict(session_id="s-1"), dict(message_id="m-start")):
                with self.assertRaises(AssertionError, msg=answer):
                    run(answer)
            self.assertEqual(
                run(dict(message_id="m-continued"))["continued"]["message_id"],
                "m-continued",
            )

    def test_chat_send_and_leave_checks_the_stored_leaving_message(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = self._cases(directory)
            member, sender = self._stub_members(cases)
            cases.aweb = lambda *args, **kwargs: subprocess.CompletedProcess(
                args, 0, json.dumps(dict(session_id="s-1")), ""
            )

            def run(rows):
                cases.chat_rows = lambda session_id: rows
                return cases.chat_send_and_leave()

            stored = dict(
                message_id="m-1", body="hello", leaving=True, **{"from": "sender"}
            )
            self.assertEqual(run([stored])["rows"], [stored])
            for rows in (
                [dict(stored, leaving=False)],
                [dict(stored, body="other")],
                [dict(stored, **{"from": "member"})],
                [stored, stored],
                [],
            ):
                with self.assertRaises(AssertionError, msg=rows):
                    run(rows)

    def test_send_and_wait_reaps_its_waiter_when_the_case_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = self._cases(directory)
            pidfile = Path(directory) / "pid"
            waiter = Path(directory) / "aweb"
            waiter.write_text(
                f"#!/bin/sh\necho $$ > {shlex.quote(str(pidfile))}\nexec sleep 60\n"
            )
            waiter.chmod(0o755)
            self._stub_members(cases)

            def launched_waiter():
                for _ in range(100):
                    if pidfile.exists() and pidfile.read_text().strip():
                        return
                    time.sleep(0.05)

            def readback_fails(alias, body):
                launched_waiter()
                raise RuntimeError("read-back failed")

            def session_found(alias, body):
                launched_waiter()
                return dict(session_id="s-1")

            def reply_fails(*args, **kwargs):
                return subprocess.CompletedProcess(args, 2, "", "reply refused")

            for failure in ("read-back", "reply"):
                pidfile.unlink(missing_ok=True)
                if failure == "read-back":
                    cases.chat_session_of = readback_fails
                else:
                    cases.chat_session_of = session_found
                    cases.aweb = reply_fails
                with self.assertRaises((AssertionError, RuntimeError), msg=failure):
                    cases.chat_send_and_wait()
                pid = int(pidfile.read_text().strip())
                with self.assertRaises(ProcessLookupError, msg=failure):
                    os.kill(pid, 0)

    def test_mail_inbox_checks_each_page_against_the_stored_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = self._cases(directory)
            member, sender = self._stub_members(cases)
            sent = [
                dict(message_id=f"m{n}", conversation_id=f"c{n}") for n in (1, 2, 3)
            ]
            cases.send = lambda *args, body: sent[["one", "two", "three"].index(body)]
            pages = {
                "unread": dict(
                    messages=[dict(message_id="m3"), dict(message_id="m2")],
                    has_more=True,
                    next_cursor="k1",
                ),
                "unread-k1": dict(messages=[dict(message_id="m1")], has_more=False),
                "all": dict(
                    messages=[dict(message_id="m3"), dict(message_id="m2")],
                    has_more=True,
                    next_cursor="k2",
                ),
                "all-k2": dict(messages=[dict(message_id="m1")], has_more=False),
            }
            continuation = (
                "Continue with: aweb mail inbox --team crew:x --identity-home /m "
                "--show-all --limit 2 --cursor k2\n"
            )
            good_text = (
                "MAILS: 2\n\n- sender — three: three\n  Message ID: m3\n"
                "- sender — two: two\n  Message ID: m2\n"
                "\nMore messages are not shown on this page.\n" + continuation
            )

            def run(args):
                key = ("all" if "--show-all" in args else "unread") + (
                    "-" + args[args.index("--cursor") + 1] if "--cursor" in args else ""
                )
                if "--json" not in args:
                    return subprocess.CompletedProcess(args, 0, state["text"], "")
                return subprocess.CompletedProcess(args, 0, json.dumps(pages[key]), "")

            cases.aweb = lambda *args, **kwargs: run(list(args))

            def stored(after_first):
                reads = iter(
                    [set(), after_first, {"m1", "m2", "m3"}, {"m1", "m2", "m3"}]
                )
                cases.read_ids = lambda *ids: next(reads)

            state = dict(text=good_text)
            stored({"m3", "m2"})
            self.assertEqual(cases.mail_inbox()["listed"], ["m3", "m2", "m1"])
            stored({"m3", "m1"})
            with self.assertRaises(AssertionError):
                cases.mail_inbox()

            def refused(message, **change):
                saved = (dict(state), dict(pages["unread"]))
                state.update(change.get("state", {}))
                pages["unread"].update(change.get("unread", {}))
                stored({"m3", "m2"})
                try:
                    with self.assertRaises(AssertionError, msg=message):
                        cases.mail_inbox()
                finally:
                    state.clear()
                    state.update(saved[0])
                    pages["unread"].clear()
                    pages["unread"].update(saved[1])

            refused(
                "a duplicated first-page row",
                unread=dict(
                    messages=[
                        dict(message_id="m3"),
                        dict(message_id="m2"),
                        dict(message_id="m3"),
                    ]
                ),
            )
            refused(
                "a text page without its messages",
                state=dict(text="MAILS: 2\n\n" + continuation),
            )
            refused(
                "a continuation without the non-default --limit",
                state=dict(text=good_text.replace(" --limit 2 --cursor", " --cursor")),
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
            files = runner.member_file_stats({"home": str(home)})
            self.assertEqual(
                sorted(files), ["controllers/example.test.key", "identity.yaml"]
            )
            self.assertEqual(files["controllers/example.test.key"][0], 3)

    def test_the_aweb_cases_name_only_what_their_module_defines(self):
        # A case that calls a name its module does not define (a missing
        # import, or a helper renamed away) fails only on the lane, and only
        # on the path that reaches it.
        saved = os.environ.get("AWEB_BIN")
        os.environ["AWEB_BIN"] = "/unused"
        try:
            runner = load("user_paths_aweb")
        finally:
            if saved is None:
                os.environ.pop("AWEB_BIN")
            else:
                os.environ["AWEB_BIN"] = saved
        source = Path(runner.__file__).read_text()
        missing = set()
        scopes = [symtable.symtable(source, runner.__file__, "exec")]
        while scopes:
            scope = scopes.pop()
            scopes.extend(scope.get_children())
            for symbol in scope.get_symbols():
                if (
                    symbol.is_referenced()
                    and (symbol.is_global() or scope.get_type() == "module")
                    and not hasattr(runner, symbol.get_name())
                    and not hasattr(builtins, symbol.get_name())
                ):
                    missing.add(symbol.get_name())
        self.assertEqual(missing, set())


if __name__ == "__main__":
    unittest.main()
