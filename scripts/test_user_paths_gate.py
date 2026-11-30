"""The early user-path stage must record a failed real journey."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import importlib.util

from fixture_repo import fixture_env, init_fixture_repo, run_fixture

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "user_paths_result", ROOT / "scripts/e2e/user_paths_result.py"
)
result_model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(result_model)
# The human paths each lane must report, as the result model defines them.
HUMAN_CASES = {
    f"{lane}/{case}" for lane in ("head", "released") for case in result_model.HUMANS
}


def declared_agent_cases(model):
    """The agent cases both lanes must run, from the declared inventory alone:
    each pair by kind and mode, and each control."""
    lanes = ("head", "released")
    pairs = {
        f"{lane}/{sender}->{receiver}/{kind}/{mode}"
        for lane in lanes
        for sender, receiver in model.PAIRS
        for kind in ("mail", "chat")
        for mode in ("plain", "v2")
    }
    return pairs | {f"{lane}/{case}" for lane in lanes for case in model.CONTROLS}


def known_failure(case):
    sender, receiver = case.split("/")[1].split("->")
    message = (
        "sending message: recipient has no published E2E encryption key; ask them to upgrade aw/Pi/channel "
        "and run `aw id encryption-key setup`, or explicitly send a server-readable upgrade note with --plaintext"
    )
    return dict(
        actor=sender,
        args=[
            "chat",
            "send-and-wait",
            receiver,
            case + "/" + "a" * 32,
            "--e2ee",
            "--wait",
            "0",
        ],
        exit=1,
        response={"error": {"code": "error", "message": message}},
        stderr=message + "\n",
        phase="initial-send",
        existing_local_session="b58ac09b-d7b0-4c70-afe3-1daf87e57cb4",
    )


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
            import json

            report = json.loads((root / "evidence/qualification.json").read_text())
            self.assertEqual(report["status"], "FAILED")
            # Every required human path is reported uncovered, by name.
            self.assertEqual(
                {row["case"] for row in report["required_humans"]}, HUMAN_CASES
            )
            for row in report["required_humans"]:
                self.assertIn(f"{row['case']}: {row['status']}\n", result.stdout)
            self.assertIn("incomplete: human paths not covered", result.stdout)

    def test_agent_failures_cleanup_budget_and_visible_human_gap(self):
        inventory = sorted(declared_agent_cases(result_model))
        lanes = {
            lane: {
                "outcomes": [
                    dict(case=case, status="PASSED")
                    for case in inventory
                    if case.startswith(lane + "/")
                ]
            }
            for lane in ["head", "released"]
        }
        lanes["released"]["version"] = "1.36.55"
        full = result_model.qualification(lanes, 100, [])
        self.assertEqual(full["status"], "PASSED")
        self.assertEqual(
            full["coverage_summary"], "incomplete: human paths not covered"
        )
        self.assertEqual(
            {row["status"] for row in full["required_humans"]},
            {"NOT COVERED: pending aweb-actu"},
        )
        self.assertTrue(
            all(
                row["case"] not in full["passed_agent_cases"]
                for row in full["required_humans"]
            )
        )
        # The gate requires and passes exactly the declared inventory.
        self.assertEqual(set(full["required_agent_cases"]), set(inventory))
        self.assertEqual(set(full["passed_agent_cases"]), set(inventory))
        self.assertEqual(full["missing_agent_cases"], [])
        self.assertEqual({row["case"] for row in full["required_humans"]}, HUMAN_CASES)
        self.assertEqual(
            {row["task"] for row in full["known_issue_budget"]},
            {"aweb-actw", "aweb-adje.15"},
        )
        self.assertEqual(full["known_issues"], [])
        self.assertEqual(
            result_model.qualification({"head": lanes["head"]}, 100, [])["status"],
            "FAILED",
        )
        self.assertEqual(result_model.qualification(lanes, 600, [])["status"], "FAILED")
        self.assertEqual(
            result_model.qualification(lanes, 100, ["owned resource remains"])[
                "status"
            ],
            "FAILED",
        )
        lanes["released"]["outcomes"][0]["status"] = "FAILED"
        self.assertEqual(result_model.qualification(lanes, 100, [])["status"], "FAILED")

    def test_fixed_released_local_chat_has_no_budget_exception(self):
        for case in ["released/t1->t2/chat/v2", "released/t2->t1/chat/v2"]:
            with self.subTest(case=case):
                passed = result_model.classify_outcome(
                    dict(case=case, status="PASSED"), "1.36.55"
                )
                self.assertEqual(passed["status"], "PASSED")
                self.assertNotIn("known_issue", passed)
                # A recurrence is an ordinary failure, including the old exact diagnostic.
                failed = result_model.classify_outcome(
                    dict(case=case, status="FAILED", failure=known_failure(case)),
                    "1.36.55",
                )
                self.assertEqual(failed["status"], "FAILED")
                self.assertNotIn("known_issue", failed)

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

    def test_passing_stage_summary_still_exposes_incomplete_human_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make = root / "make"
            make.write_text(
                '#!/bin/bash\nmkdir -p "$CANDIDATE_LOG_DIR/user-paths"\nprintf "%s\\n" "incomplete: human paths not covered" > "$CANDIDATE_LOG_DIR/user-paths/coverage-summary.txt"\n'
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
            self.assertEqual(row[-1], "incomplete: human paths not covered")


class FrozenGateInput(unittest.TestCase):
    """Real entrypoint, Git clone, reset, suite and ledger; Docker is a boundary stub."""

    def test_snapshot_survives_reset_and_focused_checks_are_reused(self):
        import hashlib
        import json
        import shutil
        import sys
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        metadata = dict(
            name="@awebai/aw",
            version="1.36.54",
            gitHead="a" * 40,
            dist=dict(
                tarball="https://example.test/aw.tgz", integrity="sha512-fixture"
            ),
        )

        class Registry(BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.requests.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(metadata).encode())

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Registry)
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                repo, commands = root / "repo", root / "bin"
                (repo / "scripts").mkdir(parents=True)
                commands.mkdir()
                for name in [
                    "candidate-docker-gate.sh",
                    "candidate-suite.sh",
                    "candidate-cleanup.sh",
                    "candidate-record.sh",
                    "candidate-network.py",
                    "fetch_released_aw.py",
                    "gate_budget.py",
                    "product_table_writes.py",
                    "release_files.py",
                ]:
                    shutil.copy2(ROOT / "scripts" / name, repo / "scripts" / name)
                for relative in (
                    "scripts/vm-gate/vm_gate/budget.py",
                    "server/tests/worker_services.py",
                    "candidate-gate/measured-work.json",
                ):
                    (repo / relative).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ROOT / relative, repo / relative)
                # Docker itself is fake in this input/ledger test. Keep the
                # wrapper's real host-preflight call, with an explicit stand-in.
                (repo / "scripts/e2e").mkdir()
                (
                    repo / "scripts/e2e/test_candidate_gate_docker_boundaries.py"
                ).write_text('print("fixture host publication PASS")\n')
                shutil.copy2(
                    ROOT / "scripts/e2e/user_paths_result.py",
                    repo / "scripts/user_paths_result.py",
                )
                (repo / "scripts/coverage_fixture.py").write_text(
                    'from user_paths_result import qualification\nr=qualification({},0,[])\nfor h in r["required_humans"]: print(h["case"]+": "+h["status"])\nprint(r["coverage_summary"])\n'
                )
                (repo / "scripts/candidate-host-pressure.py").write_text(
                    'import pathlib,sys\nif sys.argv[1]=="capture": pathlib.Path(sys.argv[2]).write_text("{}")\n'
                )
                (repo / "candidate-gate").mkdir(exist_ok=True)
                (repo / "candidate-gate/Dockerfile").write_text("FROM scratch\n")
                frozen_aw = repo / "cli/go/cmd/aw"
                frozen_aw.mkdir(parents=True)
                (frozen_aw / "main.go").write_text("package main\nfunc main() {}\n")
                frozen_wake = repo / "cli/go/internal/wake"
                frozen_wake.mkdir(parents=True)
                (frozen_wake / "channel_core_runner_bundle.mjs").write_text(
                    "export {};\n"
                )
                (repo / "naapp/library/test-vectors/blueprints/team").mkdir(
                    parents=True
                )
                (repo / "naapp/library/test-vectors/blueprints/team/proof").touch()
                (repo / "Makefile").write_text(
                    """ .DEFAULT:
\t@true
naapp-e2e-packages:
\t@echo proof/one
e2e-user-paths:
\t@python3 -c 'import os,pathlib,hashlib,json; p=pathlib.Path(os.environ["USER_PATHS_LATEST_METADATA"]); b=p.read_bytes(); pathlib.Path(os.environ["SNAPSHOT_RECEIPT"]).write_text(json.dumps(dict(body=b.decode(),digest=hashlib.sha256(b).hexdigest(),declared=os.environ.get("USER_PATHS_LATEST_SHA256"))))'
\t@python3 scripts/coverage_fixture.py
test-federation-e2e:
\t@if [ -n "$$AWEB_CANDIDATE_RELEASE_FILES" ]; then printf '%s\\n' "$$AWEB_CANDIDATE_RELEASE_FILES" > "$$RELEASE_LANE_RECEIPT"; python3 scripts/release_files.py listing "$$AWEB_CANDIDATE_RELEASE_FILES" >> "$$RELEASE_LANE_RECEIPT"; fi
""".lstrip()
                )

                def git(*args):
                    return run_fixture(
                        ["git", "-C", str(repo), *args],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout.strip()

                init_fixture_repo(repo)
                git("config", "user.name", "entrypoint test")
                git("config", "user.email", "gate@example.test")
                git("add", ".")
                git("commit", "-qm", "gate entrypoint fixture")
                git("remote", "add", "origin", str(repo))
                git("fetch", "--quiet", "origin", "main")
                blueprints = repo / "naapp/library/test-vectors/blueprints/team"
                self.assertEqual(
                    subprocess.check_output(
                        ["git", "-C", str(blueprints), "rev-parse", "--show-toplevel"],
                        text=True,
                        env=fixture_env(),
                    ).strip(),
                    str(repo.resolve()),
                )
                # Redirect only the registry transport to owned HTTP; run the real
                # freeze implementation. Every other Python command is unchanged.
                (commands / "python3").write_text(f"""#!{sys.executable}
import importlib.util,os,sys
if len(sys.argv)>2 and sys.argv[1].endswith('/fetch_released_aw.py') and sys.argv[2]=='--freeze-latest':
 from pathlib import Path
 spec=importlib.util.spec_from_file_location('fetch',sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
 print(m.freeze_latest(Path(sys.argv[3]),'http://127.0.0.1:{server.server_port}'))
else: os.execv({sys.executable!r},[{sys.executable!r},*sys.argv[1:]])
""")
                (commands / "uname").write_text('#!/bin/sh\nprintf "Linux\\n"\n')
                real_id = shutil.which("id")
                (commands / "id").write_text(f"""#!/bin/sh
printf '%s\\n' "$*" >> "$ID_LOOKUP_RECEIPT"
if [ "$*" = -un ]; then
 printf '501\\n'
 printf 'id: cannot find name for user ID 501\\n' >&2
 exit 1
fi
if [ "$*" = -u ]; then
 printf '501\\n'
 exit 0
fi
exec {real_id} "$@"
""")
                (commands / "df").write_text(
                    '#!/bin/sh\nprintf "Filesystem blocks Used Available Capacity Mounted\\nfixture 999999999 0 999999999 0 /\\n"\n'
                )
                (commands / "docker").write_text(f"""#!{sys.executable}
import os,subprocess,sys
args=sys.argv[1:]
if args[0]=='info': print('/');sys.exit(0)
if args[:2] in [['container','inspect'],['volume','inspect'],['buildx','inspect']]: sys.exit(1)
if args[:2]==['image','inspect']: sys.exit(0 if '--format' in args else 1)
if args[0]=='inspect': print('healthy' if 'Health.Status' in ' '.join(args) else '0');sys.exit(0)
if args[0]=='exec':
 text=' '.join(args);print('pg_catalog|user' if 'pg_settings' in text else 'public' if 'extnamespace' in text else '');sys.exit(0)
if args[0]=='run' and 'scripts/candidate-suite.sh' in args:
 env=dict(os.environ)
 for i,a in enumerate(args):
  if a=='-e': k,v=args[i+1].split('=',1);env[k]=v
 checkout=args[args.index('-w')+1]
 env['PATH']={str(commands)!r}+os.pathsep+env['PATH']
 # The fixture executes the actual stage script at the runner boundary.
 suite=args.index('scripts/candidate-suite.sh')
 sys.exit(subprocess.run(['bash',*args[suite:]],cwd=checkout,env=env).returncode)
if args[0]=='run': print('1000' if 'stat' in args else 'service');sys.exit(0)
if args[:2] in [['network','create'],['volume','create']]: print('owned');sys.exit(0)
""")
                for path in commands.iterdir():
                    path.chmod(0o755)
                env = {
                    k: v
                    for k, v in os.environ.items()
                    if not k.startswith(
                        ("AWEB_", "CANDIDATE_", "GATE_", "LIBRARY_E2E_", "USER_PATHS_")
                    )
                }
                (root / "home").mkdir()
                run_logs = root / "run-logs"
                run_logs.mkdir()
                env.pop("OATS_INSTANCE", None)
                env.update(
                    PATH=f"{commands}:{env['PATH']}",
                    AWEB_GATE_LEDGER=str(root / "ledger.tsv"),
                    AWEB_GATE_LOG_DIR=str(root / "logs"),
                    AWEB_GATE_RUN_LOG_ROOT=str(run_logs),
                    CLI_VERSION="1.36.54",
                    A2A_GATEWAY_VERSION="1.27.6",
                    HOME=str(root / "home"),
                    SNAPSHOT_RECEIPT=str(root / "snapshot.json"),
                    ID_LOOKUP_RECEIPT=str(root / "id-lookups"),
                    # Docker is fake here, so the budget is given, not measured.
                    GATE_CPUS="4",
                    GATE_MEMORY_MIB="8192",
                )

                def invoke(stages, expect=0, **extra):
                    settings = dict(env, **extra)
                    if stages is not None:
                        settings["AWEB_CANDIDATE_STAGES"] = stages
                    result = run_fixture(
                        ["bash", "scripts/candidate-docker-gate.sh"],
                        cwd=repo,
                        env=settings,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    if expect == 0:
                        self.assertEqual(
                            result.returncode, 0, result.stdout + result.stderr
                        )
                    else:
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                    return result.stdout + result.stderr

                def ledger_rows():
                    rows = (root / "ledger.tsv").read_text().splitlines()
                    self.assertTrue(
                        all(len(row.split("\t")) == 10 for row in rows), rows
                    )
                    self.assertEqual({row.split("\t")[6] for row in rows}, {"501"})
                    return [row for row in rows if "/" not in row.split("\t")[1]]

                invoke("checks")
                self.assertEqual(len(ledger_rows()), 1)
                self.assertEqual(
                    (root / "id-lookups").read_text().splitlines()[:2],
                    ["-un", "-u"],
                )
                self.assertTrue(
                    list((repo / "scripts/__pycache__").glob("fetch_released_aw.*.pyc"))
                )
                self.assertEqual(
                    git("status", "--porcelain", "--untracked-files=all"), ""
                )
                invoke(None)
                ledger = ledger_rows()
                self.assertEqual(len(ledger), 6, ledger)
                self.assertEqual(len({row.split("\t")[0] for row in ledger}), 1)
                receipt = json.loads((root / "snapshot.json").read_text())
                # The frozen input names its source: a registry gitHead here.
                expected = (
                    json.dumps(dict(metadata, source="gitHead"), sort_keys=True) + "\n"
                ).encode()
                digest = hashlib.sha256(expected).hexdigest()
                self.assertEqual(receipt["body"].encode(), expected)
                self.assertEqual(receipt["digest"], digest)
                self.assertEqual(receipt["declared"], digest)
                tree = git("rev-parse", "HEAD^{tree}")
                main = git("rev-parse", "refs/remotes/origin/main")
                frozen_aw_entry = git("ls-tree", main, "--", "cli/go/cmd/aw")
                self.assertTrue(frozen_aw_entry)
                frozen_wake_entry = git(
                    "ls-tree",
                    main,
                    "--",
                    "cli/go/internal/wake/channel_core_runner_bundle.mjs",
                )
                self.assertTrue(frozen_wake_entry)
                external = (
                    "CLI_VERSION=1.36.54\n"
                    "A2A_GATEWAY_VERSION=1.27.6\n"
                    f"FROZEN_AW_TREE={frozen_aw_entry}\n"
                    f"FROZEN_WAKE_BUNDLE={frozen_wake_entry}\n"
                    "REVIEWED_PRODUCT_TABLE_CEILINGS=absent\n"
                    f"RELEASED_AW={digest}\n"
                )
                self.assertEqual(
                    ledger[0].split("\t")[0],
                    tree + "-" + hashlib.sha256(external.encode()).hexdigest(),
                )
                reused = invoke(None)
                self.assertIn("no stages run", reused)
                for case in HUMAN_CASES:
                    self.assertIn(f"{case}: NOT COVERED: pending aweb-actu", reused)
                self.assertIn("incomplete: human paths not covered", reused)
                self.assertEqual(len(ledger_rows()), 6)
                # A new main with the same reviewed ceilings keeps the cached
                # checks. New reviewed ceilings on main invalidate them, even when
                # the candidate source tree and artifact are unchanged.
                next_main = git("commit-tree", tree, "-p", main, "-m", "next main")
                git("update-ref", "refs/remotes/origin/main", next_main)
                self.assertIn("no stages run", invoke("checks"))
                self.assertEqual(len(ledger_rows()), 6)
                ceilings = run_fixture(
                    ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
                    input='{"schema_version":1,"nonliteral_files":{},"files":{}}\n',
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                scripts = run_fixture(
                    ["git", "-C", str(repo), "mktree"],
                    input=git("ls-tree", f"{tree}:scripts")
                    + f"\n100644 blob {ceilings}\tproduct-table-write-ceilings.json\n",
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                root_entries = [
                    line
                    for line in git("ls-tree", tree).splitlines()
                    if line.split("\t", 1)[1] != "scripts"
                ]
                reviewed_tree = run_fixture(
                    ["git", "-C", str(repo), "mktree"],
                    input="\n".join(root_entries)
                    + f"\n040000 tree {scripts}\tscripts\n",
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                reviewed_main = git(
                    "commit-tree",
                    reviewed_tree,
                    "-p",
                    next_main,
                    "-m",
                    "reviewed ceilings",
                )
                git("update-ref", "refs/remotes/origin/main", reviewed_main)
                invoke("checks")
                rebound = ledger_rows()
                self.assertEqual(len(rebound), 7)
                self.assertNotEqual(
                    rebound[-1].split("\t")[0], ledger[0].split("\t")[0]
                )
                # Changing only the frozen artifact invalidates the key.
                metadata["version"] = "1.36.55"
                invoke("checks")
                changed = ledger_rows()
                self.assertEqual(len(changed), 8)
                self.assertNotEqual(
                    changed[-1].split("\t")[0], ledger[0].split("\t")[0]
                )
                # A main whose only change is its wake bundle invalidates the
                # key: freshness holds the candidate's bundle to main's.
                wake_blob = run_fixture(
                    ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
                    input="export const changed = 1;\n",
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                wake_index = {"GIT_INDEX_FILE": str(root / "wake-main.index")}
                git_wake = lambda *args: run_fixture(
                    ["git", "-C", str(repo), *args],
                    env={**os.environ, **wake_index},
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                git_wake("read-tree", reviewed_main)
                git_wake(
                    "update-index",
                    "--cacheinfo",
                    f"100644,{wake_blob},cli/go/internal/wake/channel_core_runner_bundle.mjs",
                )
                wake_main = git(
                    "commit-tree",
                    git_wake("write-tree"),
                    "-p",
                    reviewed_main,
                    "-m",
                    "wake bundle",
                )
                self.assertEqual(
                    git("diff", "--name-only", reviewed_main, wake_main),
                    "cli/go/internal/wake/channel_core_runner_bundle.mjs",
                )
                git("update-ref", "refs/remotes/origin/main", wake_main)
                self.assertNotIn("no stages run", invoke("checks"))
                woken = ledger_rows()
                self.assertEqual(len(woken), 9)
                self.assertNotEqual(
                    woken[-1].split("\t")[0], changed[-1].split("\t")[0]
                )
                self.assertEqual(server.requests, ["/@awebai%2faw/latest"] * 7)
                owned_runs = list(run_logs.iterdir())
                self.assertEqual(len(owned_runs), 5)
                for run in owned_runs:
                    run_id = (run / "run-id").read_text().strip()
                    self.assertEqual(
                        run.name,
                        f"aweb-candidate-gate-{git('rev-parse', 'HEAD')}-{run_id}",
                    )
                    self.assertTrue((run / "owned-resources.tsv").is_file())
                # A release gate's built files are a gate input: a pass without
                # them is not reused for them, and the lane installs the copy
                # in the run's own log directory.
                dist = root / "release-dist"
                dist.mkdir()
                for name in ("aweb-1.27.55-py3-none-any.whl", "aweb-1.27.55.tar.gz"):
                    (dist / name).write_bytes(name.encode())
                lane_receipt = root / "release-lane"
                invoke("integration", RELEASE_LANE_RECEIPT=str(lane_receipt))
                self.assertFalse(lane_receipt.exists())
                without = ledger_rows()[-1].split("\t")[0]
                released = invoke(
                    "integration",
                    AWEB_CANDIDATE_RELEASE_FILES=str(dist),
                    RELEASE_LANE_RECEIPT=str(lane_receipt),
                )
                self.assertNotIn("no stages run", released)
                with_files = ledger_rows()[-1].split("\t")[0]
                self.assertNotEqual(with_files, without)
                listing = subprocess.check_output(
                    [
                        sys.executable,
                        str(ROOT / "scripts/release_files.py"),
                        "listing",
                        str(dist),
                    ],
                    text=True,
                )
                lane_path, *lane_listing = lane_receipt.read_text().splitlines()
                self.assertEqual(Path(lane_path).name, "release-files")
                self.assertTrue(
                    Path(lane_path).parent.name.startswith("aweb-candidate-gate-")
                )
                self.assertEqual(lane_listing, listing.splitlines())
                self.assertIn(
                    "no stages run",
                    invoke("integration", AWEB_CANDIDATE_RELEASE_FILES=str(dist)),
                )
                (dist / "notes.txt").write_text("stray\n")
                refused = invoke(
                    "integration", expect=1, AWEB_CANDIDATE_RELEASE_FILES=str(dist)
                )
                self.assertIn("is not one release's built files", refused)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


class ExactMessageAssertions(unittest.TestCase):
    """Negative controls exercise the matrix's actual three-turn assertion path."""

    def test_released_contacts_only_budgets_only_the_exact_13640_readback(self):
        diagnostic = "Expected contacts_only; server stored team_and_contacts"
        for kind in ("mail", "chat"):
            case = f"released/contacts-only/{kind}"
            outcome = dict(
                case=case, status="FAILED", error=diagnostic, assertion=diagnostic
            )
            with self.subTest(case=case):
                classified = result_model.classify_outcome(outcome, "1.36.40")
                self.assertEqual(classified["status"], "KNOWN_ISSUE")
                self.assertEqual(classified["observed_status"], "FAILED")
                self.assertEqual(
                    result_model.classify_outcome(classified, "1.36.40"), classified
                )
                for changed, version in (
                    (outcome, "1.36.39"),
                    (outcome, "1.36.41"),
                    (outcome, "1.36.040"),
                    (outcome, "1.36.40-rc.1"),
                    ({**outcome, "case": f"head/contacts-only/{kind}"}, "1.36.40"),
                    ({**outcome, "assertion": None}, "1.36.40"),
                    ({**outcome, "failure": {"exit": 1}}, "1.36.40"),
                    ({**outcome, "assertion": "routing failed"}, "1.36.40"),
                    (dict(case=case, status="PASSED"), "1.36.40"),
                ):
                    self.assertEqual(
                        result_model.classify_outcome(changed, version)["status"],
                        "FAILED",
                    )
                self.assertEqual(
                    result_model.classify_outcome(
                        dict(case=case, status="PASSED"), "1.36.41"
                    )["status"],
                    "PASSED",
                )

    def test_contacts_only_requires_the_policy_read_back_from_storage(self):
        import sys
        from unittest.mock import Mock, patch

        spec = importlib.util.spec_from_file_location(
            "user_paths", ROOT / "scripts/e2e/user_paths.py"
        )
        paths = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"user_paths_result": result_model}):
            spec.loader.exec_module(paths)
        lane = paths.Lane.__new__(paths.Lane)
        lane.name, lane.version = "released", "1.36.40"
        lane.failures, lane.outcomes, lane.actors = [], [], {}
        # A released server that answers the set with the requested mode but
        # stores another one; only reading the policy back reveals it.
        stored = {"g2": "open"}

        def command(alias, *args):
            if args == ("inbound-mode",):
                return {"inbound_mode": stored[alias]}
            assert args[0] == "inbound-mode", args
            requested = args[1].replace("-", "_")
            stored[alias] = (
                "team_and_contacts" if requested == "contacts_only" else requested
            )
            return {"inbound_mode": requested}

        lane.command = command
        lane.refused = Mock()
        lane.run_case("released/contacts-only/mail", lambda: lane.contacts_only("mail"))
        # The outcome comes from the stored read-back, and the policy is restored.
        self.assertEqual(lane.outcomes[0]["observed_status"], "FAILED")
        self.assertEqual(lane.outcomes[0]["status"], "KNOWN_ISSUE")
        self.assertIn("server stored team_and_contacts", lane.outcomes[0]["error"])
        self.assertEqual(lane.failures, [])
        self.assertEqual(stored["g2"], "open")
        lane.refused.assert_not_called()

    def exercise(self, kind, encrypted, mutate=None):
        import copy
        import json
        import sys
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location(
            "user_paths", ROOT / "scripts/e2e/user_paths.py"
        )
        paths = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"user_paths_result": result_model}):
            spec.loader.exec_module(paths)
        with tempfile.TemporaryDirectory() as directory:
            lane = paths.Lane.__new__(paths.Lane)
            lane.name, lane.root, lane.results = "head", Path(directory), []
            lane.actors = {
                name: dict(
                    address=name + ".test/" + name, events=str(Path(directory) / name)
                )
                for name in ["g1", "g2"]
            }
            records = []
            mode = "encrypted_v2" if encrypted else "legacy_plaintext_v1"
            for turn, (sender, receiver) in enumerate(
                [("g1", "g2"), ("g2", "g1"), ("g1", "g2")]
            ):
                body = (
                    f"head/g1->g2/{kind}/{'v2' if encrypted else 'plain'}/nonce"
                    + ["", "/reply", "/continuation"][turn]
                )
                mid, cid = "message-" + str(turn), "conversation"
                message = dict(
                    body=body,
                    message_id=mid,
                    verification_status="verified",
                    from_address=lane.actors[sender]["address"],
                    content_mode=mode,
                    message_version=2 if encrypted else 1,
                )
                # These are DTO assertion controls, not substitute crypto proof.
                proof = dict(message_id=mid, conversation_id=cid)
                if encrypted:
                    message["encrypted_envelope"] = proof
                else:
                    message["signed_payload"] = json.dumps(proof)
                event = dict(
                    kind=kind,
                    content=body,
                    meta=dict(
                        message_id=mid,
                        conversation_id=cid,
                        verified="true",
                        trust_status="verified",
                    ),
                )
                if kind == "mail":
                    message["conversation_id"] = cid
                    inbox = dict(messages=[copy.deepcopy(message)])
                    history = dict(messages=[copy.deepcopy(message)])
                    sent = dict(message_id=mid, conversation_id=cid)
                else:
                    event["meta"]["session_id"] = cid
                    inbox = dict(
                        pending=[
                            dict(
                                last_message=body,
                                last_from_address=lane.actors[sender]["address"],
                                session_id=cid,
                            )
                        ]
                    )
                    history = dict(session_id=cid, messages=[copy.deepcopy(message)])
                    sent = (
                        dict(message_id=mid, session_id=cid)
                        if turn == 0
                        else dict(
                            message_id=mid, delivered=True, extends_wait_seconds=0
                        )
                    )
                records.append(
                    dict(event=event, inbox=inbox, history=history, sent=sent)
                )
            if mutate:
                mutate(records)
            current = -1

            def command(actor, *args, **kwargs):
                nonlocal current
                if args[1] in ["send", "send-and-wait", "reply"]:
                    current += 1
                    return records[current]["sent"]
                return records[current][
                    "inbox" if args[1] in ["inbox", "pending"] else "history"
                ]

            lane.command = command
            lane.delivered = lambda receiver, body: records[current]["event"]
            with patch.object(paths.uuid, "uuid4") as random:
                random.return_value.hex = "nonce"
                lane.flow("g1", "g2", kind, encrypted)
            self.assertEqual(len(lane.results), 1)

    def test_exact_three_turn_mail_and_chat_plain_and_v2(self):
        for kind in ["mail", "chat"]:
            for encrypted in [False, True]:
                with self.subTest(kind=kind, encrypted=encrypted):
                    self.exercise(kind, encrypted)

    def test_chat_create_requires_its_own_message_and_session_ids(self):
        for field in ["message_id", "session_id"]:
            with self.subTest(field=field):
                with self.assertRaises(KeyError):
                    self.exercise(
                        "chat", False, lambda records: records[0]["sent"].pop(field)
                    )

    def test_continuation_checks_any_returned_thread(self):
        for field in ["session_id", "conversation_id"]:
            with self.subTest(field=field):
                with self.assertRaises(AssertionError):
                    self.exercise(
                        "chat",
                        False,
                        lambda records: records[1]["sent"].update(
                            {field: "wrong-thread"}
                        ),
                    )

    def test_failed_case_keeps_exact_initial_reply_and_continuation_output(self):
        import io
        import json
        import sys
        from contextlib import redirect_stdout
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location(
            "user_paths", ROOT / "scripts/e2e/user_paths.py"
        )
        paths = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"user_paths_result": result_model}):
            spec.loader.exec_module(paths)
        with tempfile.TemporaryDirectory() as directory:
            lane = paths.Lane.__new__(paths.Lane)
            lane.name, lane.version, lane.root = "head", None, Path(directory)
            lane.binary, lane.environment = "/fixture/aw", {}
            lane.results, lane.failures, lane.outcomes = [], [], []
            lane.actors = {
                actor: dict(home=Path(directory), address="") for actor in ["g1", "g2"]
            }
            outputs = [
                '{"session_id":"thread","message_id":"first"}\n',
                '{"message_id":"reply","delivered":true}\n',
                '{"message_id":"last","delivered":true}\n',
            ]
            results = [
                subprocess.CompletedProcess([], 0, value, "stderr-" + str(i))
                for i, value in enumerate(outputs)
            ]

            def operation():
                for phase in ["initial-send", "reply", "continuation"]:
                    lane.command(
                        "g1",
                        "chat",
                        "send-and-wait" if phase == "initial-send" else "send",
                        phase=phase,
                    )
                raise AssertionError("post-send assertion")

            with (
                redirect_stdout(io.StringIO()),
                patch.object(paths.subprocess, "run", side_effect=results),
            ):
                lane.run_case("head/capture", operation)
            captured = json.loads(
                (Path(directory) / "failure-head_capture/commands.json").read_text()
            )
            self.assertEqual([row["stdout"] for row in captured], outputs)
            self.assertEqual(
                [row["stderr"] for row in captured],
                ["stderr-0", "stderr-1", "stderr-2"],
            )
            self.assertEqual(
                [row["phase"] for row in captured],
                ["initial-send", "reply", "continuation"],
            )
            self.assertEqual([row["exit"] for row in captured], [0, 0, 0])
            self.assertEqual(lane.outcomes[0]["status"], "FAILED")

    def test_each_turn_rejects_message_thread_or_mode_substitution(self):
        for kind in ["mail", "chat"]:
            changes = [
                (
                    "event id",
                    lambda r: r["event"]["meta"].update(message_id="another-message"),
                ),
                (
                    "event thread",
                    lambda r: r["event"]["meta"].update(
                        conversation_id="another-thread"
                    ),
                ),
                (
                    "history id",
                    lambda r: r["history"]["messages"][0].update(
                        message_id="another-message"
                    ),
                ),
                (
                    "mode downgrade",
                    lambda r: r["history"]["messages"][0].update(
                        content_mode="legacy_plaintext_v1"
                    ),
                ),
                (
                    "envelope id",
                    lambda r: r["history"]["messages"][0]["encrypted_envelope"].update(
                        message_id="another-message"
                    ),
                ),
                (
                    "envelope thread",
                    lambda r: r["history"]["messages"][0]["encrypted_envelope"].update(
                        conversation_id="another-thread"
                    ),
                ),
            ]
            if kind == "mail":
                changes += [
                    (
                        "inbox id",
                        lambda r: r["inbox"]["messages"][0].update(
                            message_id="another-message"
                        ),
                    ),
                    (
                        "inbox thread",
                        lambda r: r["inbox"]["messages"][0].update(
                            conversation_id="another-thread"
                        ),
                    ),
                    (
                        "history thread",
                        lambda r: r["history"]["messages"][0].update(
                            conversation_id="another-thread"
                        ),
                    ),
                ]
            else:
                changes += [
                    (
                        "event session",
                        lambda r: r["event"]["meta"].update(
                            session_id="another-thread"
                        ),
                    ),
                    (
                        "pending session",
                        lambda r: r["inbox"]["pending"][0].update(
                            session_id="another-thread"
                        ),
                    ),
                    (
                        "history session",
                        lambda r: r["history"].update(session_id="another-thread"),
                    ),
                ]
            for turn in range(3):
                for name, change in changes:
                    with self.subTest(kind=kind, turn=turn, change=name):
                        with self.assertRaises(AssertionError):
                            self.exercise(
                                kind, True, lambda records: change(records[turn])
                            )
            for turn in [1, 2]:
                with self.subTest(kind=kind, turn=turn, change="send result thread"):
                    with self.assertRaises(AssertionError):
                        self.exercise(
                            kind,
                            True,
                            lambda records: records[turn]["sent"].update(
                                {
                                    (
                                        "conversation_id"
                                        if kind == "mail"
                                        else "session_id"
                                    ): "another-thread"
                                }
                            ),
                        )
            for turn in range(3):
                with self.subTest(
                    kind=kind, turn=turn, change="plaintext mode substitution"
                ):
                    with self.assertRaises(AssertionError):
                        self.exercise(
                            kind,
                            False,
                            lambda records: records[turn]["history"]["messages"][
                                0
                            ].update(content_mode="encrypted_v2"),
                        )


class ReleasedKnownIssueBudget(unittest.TestCase):
    def setUp(self):
        # Exercise classifier boundaries with a narrower test-only range,
        # independently of the reviewed production allowance.
        from unittest.mock import patch

        rules = []
        for case in ["released/t1->t2/chat/v2", "released/t2->t1/chat/v2"]:
            failure = known_failure(case)
            rules.append(
                dict(
                    case=case,
                    task="fixture-issue",
                    minimum_version="1.36.53",
                    maximum_version="1.36.54",
                    actor=failure["actor"],
                    target=failure["args"][2],
                    exit=failure["exit"],
                    code="error",
                    message=failure["response"]["error"]["message"],
                )
            )
        guard = patch.object(result_model, "KNOWN_RELEASED_ISSUES", rules)
        guard.start()
        self.addCleanup(guard.stop)

    def test_successful_budgeted_flow_reports_only_failure_after_classification(self):
        import io
        import sys
        from contextlib import redirect_stdout
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location(
            "user_paths", ROOT / "scripts/e2e/user_paths.py"
        )
        paths = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"user_paths_result": result_model}):
            spec.loader.exec_module(paths)
        for name, expected in [("released", "FAILED"), ("head", "PASSED")]:
            lane = paths.Lane.__new__(paths.Lane)
            lane.name, lane.version = name, "1.36.53"
            lane.results, lane.outcomes, lane.failures = [], [], []
            lane.actors = {actor: dict(address="") for actor in ["t1", "t2"]}
            sent = iter(
                [
                    dict(message_id="message-" + str(turn), session_id="same-session")
                    for turn in range(3)
                ]
            )
            lane.command = lambda *args, **kwargs: next(sent)
            deliveries = []
            lane.assert_message = lambda *args: deliveries.append(args)
            case = name + "/t1->t2/chat/v2"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                lane.run_case(case, lambda: lane.flow("t1", "t2", "chat", True))
            self.assertEqual(len(deliveries), 3)
            self.assertEqual(lane.outcomes[0]["status"], expected)
            if name == "released":
                self.assertNotIn("PASS " + case, stdout.getvalue())
                self.assertIn("FAIL " + case, stdout.getvalue())
                self.assertEqual(len(lane.failures), 1)
            else:
                self.assertEqual(stdout.getvalue(), "PASS " + case + "\n")

    def test_real_lane_command_failure_is_classified_without_a_head_exception(self):
        import io
        import json
        import sys
        from contextlib import redirect_stdout
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location(
            "user_paths", ROOT / "scripts/e2e/user_paths.py"
        )
        paths = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"user_paths_result": result_model}):
            spec.loader.exec_module(paths)
        with tempfile.TemporaryDirectory() as directory:
            for name, expected in [("released", "KNOWN_ISSUE"), ("head", "FAILED")]:
                lane = paths.Lane.__new__(paths.Lane)
                lane.name, lane.version, lane.binary, lane.environment = (
                    name,
                    "1.36.53",
                    "/fixture/aw",
                    {},
                )
                lane.root = Path(directory)
                lane.results, lane.outcomes, lane.failures = [], [], []
                lane.actors = {
                    actor: dict(address="", home=Path(directory))
                    for actor in ["t1", "t2"]
                }
                case = name + "/t1->t2/chat/v2"
                failure = known_failure(case)
                lane.capture_failure = lambda *args: (
                    "b58ac09b-d7b0-4c70-afe3-1daf87e57cb4"
                )
                response = subprocess.CompletedProcess(
                    [], 1, json.dumps(failure["response"]) + "\n", failure["stderr"]
                )
                stdout = io.StringIO()
                with (
                    redirect_stdout(stdout),
                    patch.object(paths.subprocess, "run", return_value=response),
                ):
                    lane.run_case(
                        case,
                        lambda: lane.flow("t1", "t2", "chat", True),
                        ("t1", "t2", "chat", True),
                    )
                self.assertEqual(lane.outcomes[0]["status"], expected)
                self.assertEqual(len(lane.failures), 0 if name == "released" else 1)
                if name == "released":
                    self.assertTrue(
                        stdout.getvalue().startswith(
                            "KNOWN ISSUE " + case + " fixture-issue observed failure:"
                        )
                    )
                    self.assertIn(failure["stderr"].rstrip("\n"), stdout.getvalue())
                    self.assertNotIn("FAIL ", stdout.getvalue())
                    self.assertEqual(
                        lane.outcomes[0]["failure"]["response"], failure["response"]
                    )
                    unexpected = io.StringIO()
                    with redirect_stdout(unexpected):
                        lane.run_case(case, lambda: None)
                    self.assertEqual(
                        unexpected.getvalue(),
                        "FAIL "
                        + case
                        + " declared known issue passed unexpectedly or failed differently\n",
                    )
                    self.assertEqual(lane.outcomes[-1]["status"], "FAILED")
                    self.assertEqual(len(lane.failures), 1)
                else:
                    self.assertTrue(stdout.getvalue().startswith("FAIL " + case + " "))
                self.assertNotIn("PASS ", stdout.getvalue())

    def test_exact_measured_failures_only_on_each_released_cell(self):
        for case in ["released/t1->t2/chat/v2", "released/t2->t1/chat/v2"]:
            for version in ["1.36.53", "1.36.54"]:
                row = dict(case=case, status="FAILED", failure=known_failure(case))
                classified = result_model.classify_outcome(row, version)
                self.assertEqual(classified["status"], "KNOWN_ISSUE")
                self.assertEqual(classified["known_issue"]["task"], "fixture-issue")
                self.assertEqual(classified["observed_status"], "FAILED")
                # Reclassification at the parent boundary preserves the same verdict.
                self.assertEqual(
                    result_model.classify_outcome(classified, version), classified
                )

    def test_unexpected_success_wrong_failure_phase_version_or_lane_is_red(self):
        import copy

        case = "released/t1->t2/chat/v2"
        row = dict(case=case, status="FAILED", failure=known_failure(case))
        variants = [("unexpected pass", dict(case=case, status="PASSED"))]
        for field, value in [
            ("exit", 2),
            ("stderr", "different failure"),
            ("actor", "t2"),
            ("args", ["chat", "send", "--session-id", "existing", "--e2ee"]),
        ]:
            changed = copy.deepcopy(row)
            changed["failure"][field] = value
            variants.append((field, changed))
        for field, value in [
            ("message", "different key error"),
            ("code", "permission_denied"),
            ("reason", "new_reason"),
        ]:
            changed = copy.deepcopy(row)
            changed["failure"]["response"]["error"][field] = value
            variants.append((field, changed))
        for name, changed in variants:
            with self.subTest(change=name):
                self.assertEqual(
                    result_model.classify_outcome(changed, "1.36.53")["status"],
                    "FAILED",
                )
        for version in ["1.36.52", "1.36.55", "dev", "1.36.54-rc.1", None]:
            with self.subTest(version=version):
                self.assertEqual(
                    result_model.classify_outcome(row, version)["status"], "FAILED"
                )
                expected = "PASSED" if version in ["1.36.52", "1.36.55"] else "FAILED"
                self.assertEqual(
                    result_model.classify_outcome(
                        dict(case=case, status="PASSED"), version
                    )["status"],
                    expected,
                )
        for other in [
            "head/t1->t2/chat/v2",
            "released/g1->t1/chat/v2",
            "released/t1->t2/mail/v2",
        ]:
            changed = copy.deepcopy(row)
            changed["case"] = other
            self.assertEqual(
                result_model.classify_outcome(changed, "1.36.53")["status"], "FAILED"
            )


if __name__ == "__main__":
    unittest.main()
