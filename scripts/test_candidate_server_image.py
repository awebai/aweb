"""Actual release recipe and OCI inspector; Docker transport is scripted, never run locally."""

import hashlib
import importlib.util
import json
import os
import signal
import time
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/vm-gate/tests"))
sys.path.insert(0, str(ROOT / "scripts/vm-gate"))
from vm_gate.executor import Executor
from vm_gate.errors import Infrastructure
from oci_fixture import Layout, INDEX, CONFIG, MANIFEST, LAYER

spec = importlib.util.spec_from_file_location(
    "exporter", ROOT / "scripts/candidate_server_image.py"
)
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)


class ServerExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "server").mkdir()
        for name in [
            "publish_release.py",
            "release_versions.py",
            "oci-exact-publish.sh",
        ]:
            shutil.copyfile(ROOT / "scripts" / name, self.repo / "scripts" / name)
        (self.repo / "server/pyproject.toml").write_text(
            '[project]\nversion="1.27.57"\n'
        )
        (self.repo / "server/Dockerfile").write_text("FROM scratch\n")

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", str(self.repo), *args],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()

        self.git = git
        git("init", "-q")
        git("config", "user.email", "fixture@example.test")
        git("config", "user.name", "fixture")
        git("add", ".")
        git("commit", "-qm", "pinned fixture")
        self.sha = git("rev-parse", "HEAD")
        self.tree = git("rev-parse", "HEAD^{tree}")
        self.out = self.base / "out"
        self.out.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.calls = self.base / "calls.jsonl"
        docker = self.bin / "docker"
        docker.write_text("""#!/usr/bin/env python3
import json,os,shutil,sys
from pathlib import Path
args=sys.argv[1:]
with open(os.environ['EXPORT_CALLS'],'a') as f:f.write(json.dumps(args)+'\\n')
assert args[:2]==['buildx','build']
if os.environ.get('EXPORT_FAIL'):sys.exit(23)
out=args[args.index('--output')+1].split('dest=',1)[1]
shutil.copyfile(os.environ['EXPORT_FIXTURE'],out)
""")
        docker.chmod(0o755)
        self.fixture = self.base / "fixture.oci.tar"
        self.env = {
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "EXPORT_CALLS": str(self.calls),
            "EXPORT_FIXTURE": str(self.fixture),
            "BUILDX_CONFIG": str(self.base / "buildx"),
            "BUILDX_BUILDER": "candidate-owned-fixture",
        }
        self.layout()

    def layout(self, *, revision=None, platforms=("amd64", "arm64"), corrupt=False):
        layout = Layout()
        members = []
        for arch in platforms:
            config = layout.add(
                {
                    "os": "linux",
                    "architecture": arch,
                    "config": {
                        "Labels": {
                            "org.opencontainers.image.revision": revision or self.sha,
                            "org.opencontainers.image.version": "1.27.57",
                        }
                    },
                },
                CONFIG,
            )
            layer = layout.add(("layer " + arch).encode(), LAYER)
            manifest = layout.add(
                {"schemaVersion": 2, "config": config, "layers": [layer]}, MANIFEST
            )
            members.append(
                {**manifest, "platform": {"os": "linux", "architecture": arch}}
            )
        top = layout.add({"schemaVersion": 2, "manifests": members}, INDEX)
        if corrupt:
            layout.blobs[layer["digest"]] = b"wrong blob bytes"
        layout.write(self.fixture, top)

    def run_export(self):
        with patch.dict(os.environ, self.env):
            return exporter.export(self.repo, self.sha, self.tree, self.out)

    def test_actual_release_builder_and_inspector_bind_both_platforms(self):
        result = self.run_export()
        calls = [json.loads(l) for l in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 1)
        argv = calls[0]
        self.assertEqual(argv[:2], ["buildx", "build"])
        self.assertEqual(argv[argv.index("--file") + 1], "server/Dockerfile")
        self.assertEqual(argv[argv.index("--platform") + 1], "linux/amd64,linux/arm64")
        self.assertIn("--provenance=false", argv)
        self.assertIn("--sbom=false", argv)
        self.assertIn("org.opencontainers.image.revision=" + self.sha, argv)
        self.assertEqual(
            set(result["identity"]["platforms"]), {"linux/amd64", "linux/arm64"}
        )
        self.assertEqual(
            result["archive_sha256"],
            hashlib.sha256(self.fixture.read_bytes()).hexdigest(),
        )
        self.assertEqual(result["source_tree"], self.tree)
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertFalse(any(a in argv for a in ["--push", "create", "--privileged"]))

    def test_wrong_original_revision_refuses(self):
        self.layout(revision="a" * 40)
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_export()
        self.assertFalse((self.out / "server-receipt.json").exists())

    def test_missing_platform_refuses(self):
        self.layout(platforms=("amd64",))
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_export()
        self.assertFalse((self.out / "server-receipt.json").exists())

    def test_corrupt_blob_refuses(self):
        self.layout(corrupt=True)
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_export()
        self.assertFalse((self.out / "server-receipt.json").exists())

    def test_build_failure_does_not_publish_success_receipt(self):
        self.env["EXPORT_FAIL"] = "1"
        with self.assertRaisesRegex(Exception, "failed"):
            self.run_export()
        self.assertFalse((self.out / "server-receipt.json").exists())

    def test_dirty_or_wrong_source_stops_before_docker(self):
        (self.repo / "extra").write_text("untracked")
        with self.assertRaisesRegex(ValueError, "not clean"):
            self.run_export()
        (self.repo / "extra").unlink()
        with self.assertRaisesRegex(ValueError, "coordinate mismatch"):
            exporter.check_source(self.repo, "b" * 40, self.tree)
        self.assertFalse(self.calls.exists())

    def test_no_worker_and_existing_artifact_refuse_before_build(self):
        self.env["BUILDX_BUILDER"] = ""
        with self.assertRaisesRegex(ValueError, "worker"):
            self.run_export()
        self.env["BUILDX_BUILDER"] = "candidate-owned-fixture"
        (self.out / "server.oci.tar").write_bytes(b"original")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.run_export()
        self.assertEqual((self.out / "server.oci.tar").read_bytes(), b"original")
        self.assertFalse(self.calls.exists())

    def wrapper_fixture(self):
        # Execute the real wrapper/cleanup with only host/Docker boundaries scripted.
        for name in ["candidate-cleanup.sh"]:
            shutil.copyfile(ROOT / "scripts" / name, self.repo / "scripts" / name)
        (self.repo / "scripts/gate_budget.py").write_text(
            'print("GATE_CPUS=2\\nGATE_MEMORY_MIB=8192\\nGATE_BUDGET_SOURCE=fixture\\nGATE_LANE_SHARE_ARTIFACTS=2")\n'
        )
        (self.repo / "scripts/candidate-host-pressure.py").write_text(
            'import pathlib,sys\nif sys.argv[1]=="capture":pathlib.Path(sys.argv[2]).write_text("{}")\n'
        )
        self.git("add", ".")
        self.git("commit", "-qm", "wrapper boundaries")
        self.sha = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.git("update-ref", "refs/remotes/origin/main", self.sha)
        self.layout()
        state = self.base / "builder-state"
        (self.bin / "docker").write_text("""#!/usr/bin/env python3
import json,os,shutil,sys,time
from pathlib import Path
a=sys.argv[1:];state=Path(os.environ['EXPORT_STATE'])
with open(os.environ['EXPORT_CALLS'],'a') as f:f.write(json.dumps(a)+'\\n')
if a[:2]==['buildx','create']:state.touch()
elif a[:2]==['buildx','rm']:
 if not os.environ.get('EXPORT_CLEANUP_FAIL'):state.unlink(missing_ok=True)
elif a[:2]==['buildx','build']:
 if os.environ.get('EXPORT_HOLD'):
  Path(os.environ['EXPORT_READY']).write_text(str(os.getpid()))
  while True:time.sleep(1)
 if os.environ.get('EXPORT_FAIL'):print('planned build failure',file=sys.stderr);sys.exit(23)
 out=a[a.index('--output')+1].split('dest=',1)[1];shutil.copyfile(os.environ['EXPORT_FIXTURE'],out)
elif a[:1]==['info']:
 if '--format' in a:print('/tmp')
elif a[:1]==['update']:pass
elif a[:2]==['container','inspect']:
 sys.exit(0 if os.environ.get('EXPORT_CLEANUP_FAIL') and a[-1].startswith('buildx_buildkit_') and state.exists() else 1)
elif a[:2]==['buildx','inspect']:sys.exit(0 if state.exists() else 1)
elif a[:2] in [['volume','inspect'],['image','inspect']]:sys.exit(1)
elif a[:1]==['rm']:sys.exit(1 if os.environ.get('EXPORT_CLEANUP_FAIL') else 0)
elif a[:2] in [['ps','-aq'],['network','ls'],['volume','ls']] or a[:1]==['images']:pass
else:raise SystemExit('unexpected docker call '+repr(a))
""")
        (self.bin / "df").write_text(
            '#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 2000000000 1 1900000000 1%% /\\n"\n'
        )
        (self.bin / "df").chmod(0o755)
        (self.bin / "uname").write_text("#!/bin/sh\necho Linux\n")
        (self.bin / "uname").chmod(0o755)
        return state

    def test_full_export_wrapper_owns_and_cleans_worker_without_ledger_credit(self):
        state = self.wrapper_fixture()
        out = self.base / "wrapper-out"
        ledger = self.base / "ledger.tsv"
        registry = self.base / "runs.tsv"
        env = {
            **os.environ,
            **self.env,
            "EXPORT_STATE": str(state),
            "AWEB_GATE_LEDGER": str(ledger),
            "AWEB_GATE_RUN_REGISTRY": str(registry),
        }
        r = subprocess.run(
            [
                "bash",
                str(ROOT / "scripts/candidate-docker-gate.sh"),
                "--export-server-image",
                str(out),
                "--source-root",
                str(self.repo),
                "--source-sha",
                self.sha,
                "--source-tree",
                self.tree,
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            r.returncode,
            0,
            r.stderr + "\n" + (out / "export.log").read_text()
            if (out / "export.log").exists()
            else r.stderr,
        )
        self.assertEqual((out / "export.exit").read_text().strip(), "0")
        self.assertTrue((out / "server.oci.tar").is_file())
        self.assertFalse(state.exists())
        self.assertIn(
            "candidate gate cleanup PASSED", (out / "wrapper-verdict.log").read_text()
        )
        self.assertFalse(ledger.exists())
        self.assertFalse((out / "summary.tsv").exists())
        calls = [json.loads(l) for l in self.calls.read_text().splitlines()]
        self.assertEqual(sum(a[:2] == ["buildx", "create"] for a in calls), 1)
        self.assertEqual(sum(a[:2] == ["buildx", "build"] for a in calls), 1)
        self.assertTrue(any(a[:2] == ["buildx", "rm"] for a in calls))
        self.assertFalse(any(a[:1] == ["run"] for a in calls))
        # Planned failed-build neighbour must keep its cause and still remove the worker.
        failed = self.base / "failed-wrapper-out"
        env["EXPORT_FAIL"] = "1"
        r = subprocess.run(
            [
                "bash",
                str(ROOT / "scripts/candidate-docker-gate.sh"),
                "--export-server-image",
                str(failed),
                "--source-root",
                str(self.repo),
                "--source-sha",
                self.sha,
                "--source-tree",
                self.tree,
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(state.exists())
        self.assertFalse(ledger.exists())
        self.assertIn("planned build failure", (failed / "export.log").read_text())
        self.assertIn(
            "candidate gate cleanup PASSED",
            (failed / "wrapper-verdict.log").read_text(),
        )
        self.assertFalse((failed / "server-receipt.json").exists())
        rows = [line.split("\t") for line in registry.read_text().splitlines()]
        self.assertEqual([row[1] for row in rows], [str(out), str(failed)])
        self.assertTrue(
            all(
                (Path(row[1]) / "run-id").read_text().strip() == row[0]
                and row[2] == "server-image-export"
                for row in rows
            )
        )

    def test_supervisor_joins_interrupted_export_and_requires_real_cleanup(self):
        state = self.wrapper_fixture()
        for fail_cleanup, stop_signal in [
            (False, signal.SIGTERM),
            (True, signal.SIGTERM),
            (False, signal.SIGINT),
        ]:
            with self.subTest(fail_cleanup=fail_cleanup, signal=stop_signal):
                control = self.base / (
                    ("interrupted-bad" if fail_cleanup else "interrupted-good")
                    + str(stop_signal)
                )
                control.mkdir()
                ready = control / "ready"
                out = control / "output"
                ledger = control / "ledger.tsv"
                env = {
                    **os.environ,
                    **self.env,
                    "PYTHONPATH": str(ROOT / "scripts/vm-gate"),
                    "EXPORT_STATE": str(state),
                    "EXPORT_HOLD": "1",
                    "EXPORT_READY": str(ready),
                    "AWEB_GATE_LEDGER": str(ledger),
                }
                if fail_cleanup:
                    env["EXPORT_CLEANUP_FAIL"] = "1"
                command = [
                    sys.executable,
                    "-B",
                    "-m",
                    "vm_gate.supervisor",
                    "run",
                    str(control),
                    # The grace: enough for the real cleanup on a busy machine,
                    # which takes seconds there. It must not end in this test.
                    "30",
                    "bash",
                    str(ROOT / "scripts/candidate-docker-gate.sh"),
                    "--export-server-image",
                    str(out),
                    "--source-root",
                    str(self.repo),
                    "--source-sha",
                    self.sha,
                    "--source-tree",
                    self.tree,
                ]
                process = subprocess.Popen(
                    command,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    deadline = time.monotonic() + 10
                    while (
                        not ready.exists()
                        and process.poll() is None
                        and time.monotonic() < deadline
                    ):
                        time.sleep(0.01)
                    self.assertTrue(
                        ready.exists(), "export did not reach its held build"
                    )
                    process.send_signal(stop_signal)
                    stdout, stderr = process.communicate(timeout=45)
                finally:
                    if process.poll() is None:
                        if ready.exists():
                            try:
                                group = os.getpgid(int(ready.read_text()))
                                if group != os.getpgrp():
                                    os.killpg(group, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                        process.kill()
                        process.communicate()
                receipt = json.loads((control / "supervisor-receipt.json").read_text())
                self.assertEqual(process.returncode, 128 + stop_signal, stdout + stderr)
                self.assertEqual(receipt["raw_exit"], 128 + stop_signal)
                self.assertTrue(receipt["group_settled"])
                self.assertFalse(receipt["grace_expired"])
                self.assertEqual(receipt["finalized"], not fail_cleanup, receipt)
                self.assertEqual(
                    receipt["gate_cleanup"][0]["status"],
                    "absent" if fail_cleanup else "passed",
                )
                self.assertEqual(state.exists(), fail_cleanup)

                class ReceiptTransport:
                    def run(self, command, **kwargs):
                        output = (
                            json.dumps(receipt)
                            if command.endswith("/supervisor-receipt.json")
                            else str(128 + stop_signal) + "\n"
                            if command.endswith("/gate-exit")
                            else ""
                        )
                        return subprocess.CompletedProcess([], 0, output, "")

                observed = control / "executor-observation"
                observed.mkdir()
                executor = Executor(
                    {"ledger": "/ledger/rows", "owner": "fixture"},
                    observed,
                    {"sha": self.sha},
                    "export",
                    None,
                )
                executor.transport = ReceiptTransport()
                if fail_cleanup:
                    with self.assertRaisesRegex(
                        Infrastructure, "interrupted without verified cleanup"
                    ):
                        executor.execute(server={}, timeout=30)
                else:
                    self.assertEqual(
                        executor.execute(server={}, timeout=30), 128 + stop_signal
                    )
                self.assertFalse(ledger.exists())
                self.assertFalse((out / "summary.tsv").exists())
                self.assertFalse((out / "interruption.tsv").exists())
                if not fail_cleanup:
                    proof = json.loads((out / "export-interruption.json").read_text())
                    self.assertEqual(proof["kind"], "server-image-export")
                    self.assertTrue(proof["child_joined"])
                    self.assertEqual(proof["exit"], 128 + stop_signal)
                    self.assertNotIn("writer_exit", proof)
                state.unlink(missing_ok=True)

    def test_shell_source_guard_refuses_before_docker(self):
        env = {**os.environ, **self.env, "EXPORT_FAIL": "1"}
        r = subprocess.run(
            [
                "bash",
                str(ROOT / "scripts/candidate-docker-gate.sh"),
                "--export-server-image",
                str(self.base / "new-out"),
                "--source-root",
                str(self.repo),
                "--source-sha",
                "b" * 40,
                "--source-tree",
                self.tree,
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 2)
        self.assertFalse(self.calls.exists())
        self.assertFalse((self.base / "new-out").exists())


if __name__ == "__main__":
    unittest.main()
