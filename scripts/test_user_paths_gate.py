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
                "aweb/id-team-create/in-a-prepared-namespace",
                "aweb/id-team-create/refused-without-the-controller",
                "aweb/id-team/register-and-set-server",
                "aweb/id-team/add-member",
                "aweb/id-team/fetch-cert",
                "aweb/id-team/install-cert",
                "aweb/id-exchange/agent-cross-issuer-admission",
                "aweb/id-team/list",
                "aweb/id-team/members",
                "aweb/who",
                "aweb/workspace/status-roster",
                "aweb/id-team/remove-member",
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
                "aweb/mail/send-reply-show",
                "aweb/mail/encrypted-send-reply-show",
                "aweb/mail/global-send-by-address",
                "aweb/mail/ack",
                "aweb/chat/history-plain-and-encrypted",
                "aweb/chat/read-and-extend-wait",
                "aweb/inbound-mode/team-and-contacts-admits-a-teammate",
                "aweb/inbound-mode/contacts-only-refuses-a-non-contact",
                "aweb/contacts/admit-under-contacts-only-until-removed",
                "aweb/mail/nonresident-refused",
                "aweb/chat/pending-and-held-recovery",
                "aweb/events/stream-wakes-and-the-reply-continues",
                "aweb/chat/send-and-leave",
                "aweb/chat/send-and-wait",
                "aweb/chat/send",
                "aweb/id-grant/mint",
                "aweb/id-grant/list-show-revoke",
                "aweb/plugin/install-refusals",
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

    def started(self, stack, **kwargs):
        """start_stack against a recording compose: each `up` with the
        services it names and the compose file it read."""
        ups = []

        class Done:
            stdout = "dns-container\n"

        def compose(*args, **_):
            if args[0] == "up":
                named = [a for a in args[1:] if not a.startswith("-") and a != "never"]
                ups.append((named, json.loads(stack.COMPOSE.read_text())))
            return Done()

        class Inspected:
            stdout = "172.25.0.2\n"

        stack.compose = compose
        stack.run = lambda *args, **kwargs: Inspected()
        stack.wait_ready = lambda: None
        stack.start_stack(**kwargs)
        return ups

    def test_the_stack_starts_its_services_only_once_the_resolver_is_known(self):
        with tempfile.TemporaryDirectory() as directory:
            stack = self.stack_module(directory, Path(directory) / "evidence")
            stack.LOCAL_IMAGES.update(
                runtime="runtime", postgres="postgres", redis="redis"
            )
            (Path(directory) / "work/dns").mkdir(parents=True, exist_ok=True)
            stack.WORK = Path(directory) / "work"
            stack.COMPOSE = Path(directory) / "compose.json"
            ups = self.started(stack)
            self.assertEqual(ups[0], (["dns"], stack.configuration()))
            for named, written in ups[1:]:
                self.assertEqual(written, stack.configuration("172.25.0.2"))
            later = [name for named, _ in ups[1:] for name in named]
            for name in ("postgres", "redis", "awid", "server", "peer", "cli"):
                self.assertIn(name, later)

    def test_a_stage_can_configure_every_compose_file_the_stack_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            stack = self.stack_module(directory, Path(directory) / "evidence")
            stack.LOCAL_IMAGES.update(
                runtime="runtime", postgres="postgres", redis="redis"
            )
            (Path(directory) / "work/dns").mkdir(parents=True, exist_ok=True)
            stack.WORK = Path(directory) / "work"
            stack.COMPOSE = Path(directory) / "compose.json"

            def configure(configured, dns):
                return dict(configured, stage=dns)

            ups = self.started(stack, configure=configure)
            self.assertEqual(ups[0][1], dict(stack.configuration(), stage=None))
            for _, written in ups[1:]:
                self.assertEqual(
                    written, dict(stack.configuration("172.25.0.2"), stage="172.25.0.2")
                )

    def test_the_client_has_a_writable_home_of_its_own(self):
        # aweb keeps its trust store under the user's HOME and reports a
        # sender verification_stale when it cannot save a pin. The client
        # runs as the host's numeric uid, which has no passwd entry, so the
        # container's default HOME is /, where that uid cannot write. The
        # client's HOME is a tmpfs any uid can write, gone with the stack.
        with tempfile.TemporaryDirectory() as directory:
            stack = self.stack_module(directory, Path(directory) / "evidence")
            stack.LOCAL_IMAGES.update(
                runtime="runtime", postgres="postgres", redis="redis"
            )
            cli = stack.configuration()["services"]["cli"]
        home = cli["environment"]["HOME"]
        self.assertTrue(home.startswith("/") and home != "/", home)
        self.assertIn(f"{home}:mode=1777", cli["tmpfs"])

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
            services = stack.configuration()["services"]
            server = services["server"]
            # This disposable profile owns fresh registry rows. Both real
            # servers require registered certificates; host defaults cannot
            # silently turn a signature-only run into membership evidence.
            for name in ("server", "peer"):
                self.assertEqual(
                    services[name]["environment"].get(
                        "AWEB_REQUIRE_REGISTERED_CERTIFICATES"
                    ),
                    "true",
                    name,
                )
        origin = server["environment"]["AWEB_PUBLIC_ORIGIN"]
        self.assertEqual(origin, cases.SERVICE_ORIGIN)
        # The API is served under /api, as a hosted service mounts it: the
        # service registers at its origin and members connect to its base.
        self.assertEqual(cases.SERVICE, origin + "/api")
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

    def test_each_case_seats_its_members_in_homes_of_their_own(self):
        # A member's home is WORK/aweb/<name>: two cases naming the same seat
        # meet one home, and the second's id create --local is refused there.
        import ast

        tree = ast.parse((ROOT / "scripts/e2e/user_paths_aweb.py").read_text())
        named = [
            node.args[0].value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"seat", "correspondents", "global_member"}
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ]
        self.assertEqual(sorted({name for name in named if named.count(name) > 1}), [])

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

    def test_a_non_participants_read_is_the_missing_ids_404_and_nothing_else(self):
        # aweb/mail/send-reply-show: a non-participant's exact read must be the
        # same not-found refusal as an id that does not exist: exit 2,
        # http_status 404, the same envelope once ids are masked. Matching
        # failures of any other kind are no proof.
        saved = os.environ.get("AWEB_BIN")
        os.environ["AWEB_BIN"] = "/unused"
        try:
            runner = load("user_paths_aweb")
        finally:
            if saved is None:
                os.environ.pop("AWEB_BIN")
            else:
                os.environ["AWEB_BIN"] = saved

        def result(code, status, message):
            error = dict(code="http_error", message=message)
            if status is not None:
                error["http_status"] = status
            return subprocess.CompletedProcess(
                [], code, stdout=json.dumps(dict(error=error)), stderr=""
            )

        refused = runner.same_not_found(
            result(2, 404, "Message not found: id-1"),
            "id-1",
            result(2, 404, "Message not found: id-2"),
            "id-2",
        )
        self.assertEqual(refused["error"]["http_status"], 404)
        for foreign, missing in [
            (result(2, 500, "boom"), result(2, 500, "boom")),
            (
                result(1, 404, "Message not found: id-1"),
                result(1, 404, "Message not found: id-2"),
            ),
            (result(2, None, "no status"), result(2, None, "no status")),
            (
                result(2, 404, "Message not found: id-1"),
                result(2, 404, "Forbidden: id-2"),
            ),
            (result(0, 404, "x"), result(2, 404, "x")),
        ]:
            with self.assertRaises(AssertionError):
                runner.same_not_found(foreign, "id-1", missing, "id-2")

    def test_a_published_name_holds_one_record_the_latest(self):
        # A namespace's controller is prepared again when its team is created,
        # and each preparation publishes its _awid record. A name holds the
        # one record last published, as an operator's DNS does: two records
        # at one name are refused by a client that reads them (Go's resolver
        # returns both; aweb refuses multiple awid records), whatever a
        # deduplicating reader shows.
        saved = os.environ.get("AWEB_BIN")
        os.environ["AWEB_BIN"] = "/unused"
        try:
            runner = load("user_paths_aweb")
        finally:
            if saved is None:
                os.environ.pop("AWEB_BIN")
            else:
                os.environ["AWEB_BIN"] = saved
        stack = load("user_paths_stack")
        with tempfile.TemporaryDirectory() as work:
            runner.WORK = Path(work)
            (Path(work) / "dns").mkdir()
            zone = Path(work) / "dns/test.zone"
            zone.write_text(stack.EMPTY_ZONE)
            runner.publish_txt("_awid.one.test", "awid=v1; controller=a;")
            runner.publish_txt("_awid.two.test", "awid=v1; controller=b;")
            runner.publish_txt("_awid.one.test", "awid=v1; controller=a;")
            runner.publish_txt("_awid.one.test", "awid=v1; controller=c;")
            text = zone.read_text()
        records = [line for line in text.splitlines() if " IN TXT " in line]
        self.assertEqual(
            records,
            [
                '_awid.two.test. 1 IN TXT "awid=v1; controller=b;"',
                '_awid.one.test. 1 IN TXT "awid=v1; controller=c;"',
            ],
        )
        self.assertIn("(5 1 1 1 1)", text)

    def test_a_repeat_chat_read_hands_the_refused_reads_their_own_baseline(self):
        # aweb/chat/read-and-extend-wait: a repeat read may move only the
        # reader's receipt for the session and, through its update trigger,
        # that session's last_seq (migrations/aweb/001_initial.sql,
        # assign_chat_session_seq); the refused reads after it are measured
        # from a baseline taken after the repeat and may move nothing, receipt
        # and last_seq included. One baseline for both makes every refusal
        # fail.
        saved = os.environ.get("AWEB_BIN")
        os.environ["AWEB_BIN"] = "/unused"
        try:
            runner = load("user_paths_aweb")
        finally:
            if saved is None:
                os.environ.pop("AWEB_BIN")
            else:
                os.environ["AWEB_BIN"] = saved
        member = dict(home="/member", team_id="t", did="did:key:member")
        bystander = dict(home="/bystander", team_id="t")
        reads = [dict(message_id="m1", did="did:key:member", read_at="t0")]
        sessions, receipts = "aweb.chat_sessions", "aweb.chat_read_receipts"

        def world(repeat_moves=(), refusal_moves=()):
            # The store as the service holds it: one digest per chat table,
            # where the sessions table's is the target session's other fields
            # and its receipts table's is the reader's receipt's read position
            # and time; the target's last_seq, the reader's receipt's identity
            # (its row, session, did and agent), the other sessions and the
            # other receipts apart; and the recorded reads.
            state = {table: 0 for table in runner.CHAT_TABLES}
            state.update(
                last_seq=0,
                receipt_identity=0,
                other_sessions=0,
                other_receipts=0,
                reads=list(reads),
            )

            def moved(changes):
                for change in changes:
                    if change == "reads":
                        state["reads"] = [dict(reads[0], read_at="t1")]
                    else:
                        state[change] += 1

            def aweb(*args):
                if args[args.index("--identity-home") + 1] == member["home"]:
                    moved((receipts, "last_seq", *repeat_moves))
                    out = dict(success=True, messages_marked=0)
                    return subprocess.CompletedProcess([], 0, json.dumps(out), "")
                moved(refusal_moves)
                session = args[args.index("--session-id") + 1]
                error = dict(
                    code="http_error",
                    message=f"Session not found: {session}",
                    http_status=404,
                )
                return subprocess.CompletedProcess(
                    [], 2, json.dumps(dict(error=error)), ""
                )

            def whole(table):
                if table == sessions:
                    return (state[sessions], state["last_seq"], state["other_sessions"])
                if table == receipts:
                    return (
                        state[receipts],
                        state["receipt_identity"],
                        state["other_receipts"],
                    )
                return state[table]

            def repeat_digests(session, did):
                self.assertEqual((session, did), ("s1", member["did"]))
                return {
                    t: whole(t)
                    for t in runner.CHAT_TABLES
                    if t not in (sessions, receipts)
                } | {
                    sessions: (state[sessions], state["other_sessions"]),
                    receipts: (state["receipt_identity"], state["other_receipts"]),
                }

            runner.aweb = aweb
            runner.standing_cached = lambda _member: None
            runner.home_bytes = lambda _home: b"home"
            runner.store_digests = lambda tables, *_: {t: whole(t) for t in tables}
            runner.chat_repeat_digests = repeat_digests
            runner.chat_reads = lambda _session: state["reads"]

        def handoff():
            return runner.chat_repeat_then_refused(
                member, bystander, "s1", "m1", "m2", reads
            )

        world()
        again, refused = handoff()
        self.assertEqual(again["messages_marked"], 0)
        self.assertEqual(refused["error"]["http_status"], 404)
        for repeat_moves, refusal_moves in [
            (("reads",), ()),
            (("aweb.chat_messages",), ()),
            (("aweb.chat_sessions",), ()),
            (("aweb.chat_participants",), ()),
            (("aweb.chat_message_reads",), ()),
            (("other_sessions",), ()),
            (("other_receipts",), ()),
            (("receipt_identity",), ()),
            ((), ("aweb.chat_read_receipts",)),
            ((), ("receipt_identity",)),
            ((), ("last_seq",)),
            ((), ("aweb.chat_sessions",)),
            ((), ("other_sessions",)),
            ((), ("other_receipts",)),
            ((), ("aweb.chat_message_reads",)),
        ]:
            world(repeat_moves, refusal_moves)
            with self.assertRaises(AssertionError):
                handoff()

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
