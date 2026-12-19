"""Controls for the Hermes stage's own evidence: a probe killed at its bound
keeps what it wrote and fails, and a run that stops before its cases never
leaves an earlier run's verdict standing."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_user_paths_gate import load


class HermesStageEvidence(unittest.TestCase):
    def stage(self, directory):
        """The stage module as a run imports it, over its own evidence."""
        env = dict(
            USER_PATHS_EVIDENCE=str(Path(directory) / "evidence"),
            AWEB_DOCKER_BIND_ROOT=directory,
            USER_PATHS_HERMES_IMAGE="aweb-user-paths-hermes:control",
            HERMES_SOURCE_SHA="0" * 40,
        )
        with mock.patch.dict(os.environ, env):
            sys.modules.pop("user_paths_stack", None)
            try:
                return load("user_paths_hermes_stack")
            finally:
                # The stage keeps its own reference; no later import sees it.
                sys.modules.pop("user_paths_stack", None)

    def test_a_probe_killed_at_its_bound_keeps_its_output_and_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            run = subprocess.run

            def probe(_argv, **kwargs):
                # A real process that writes to both streams and outlives its bound.
                return run(
                    [
                        sys.executable,
                        "-c",
                        "import sys, time;"
                        " print('partial out', flush=True);"
                        " print('partial err', file=sys.stderr, flush=True);"
                        " time.sleep(30)",
                    ],
                    **kwargs,
                )

            with mock.patch.object(stage.subprocess, "run", probe):
                result = stage.in_client("slow", ["probe"], 2)
            self.assertEqual(result.returncode, 124)
            self.assertIn("partial out", result.stdout)
            self.assertIn("partial err", result.stderr)
            self.assertIn("timed out", result.stderr)
            kept = stage.stack.EVIDENCE / "hermes/slow"
            self.assertIn("partial out", (kept / "stdout.txt").read_text())
            self.assertIn("partial err", (kept / "stderr.txt").read_text())
            self.assertTrue((kept / "exit.txt").read_text().startswith("124 "))
            stage.record("slow", "FAILED", result)
            recorded = json.loads(
                (stage.stack.EVIDENCE / "hermes/results.json").read_text()
            )["outcomes"]
            self.assertEqual(
                [(o["case"], o["status"], o["exit"]) for o in recorded],
                [("slow", "FAILED", 124)],
            )

    def test_a_run_stopped_before_its_cases_replaces_an_earlier_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            (evidence / "hermes").mkdir(parents=True)
            # What an earlier passing invocation left in the same directory.
            (evidence / "hermes/summary.txt").write_text(
                "user-paths-hermes PASSED; passed 11/11\n"
            )
            (evidence / "hermes/results.json").write_text(
                json.dumps(dict(outcomes=[dict(case="chat", status="PASSED")]))
            )
            (evidence / "source-sha.txt").write_text("1" * 40 + "\n")
            # Docker, as the run finds it, refuses every image read.
            tools = Path(directory) / "bin"
            tools.mkdir()
            (tools / "docker").write_text("#!/bin/sh\nexit 1\n")
            (tools / "docker").chmod(0o755)
            stage = self.stage(directory)
            handlers = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
            path = str(tools) + os.pathsep + os.environ["PATH"]
            try:
                with mock.patch.dict(os.environ, PATH=path):
                    with self.assertRaises(RuntimeError):
                        stage.main()
            finally:
                for s, handler in handlers.items():
                    signal.signal(s, handler)
            summary = (evidence / "hermes/summary.txt").read_text()
            self.assertTrue(summary.startswith("user-paths-hermes FAILED"), summary)
            self.assertEqual(
                json.loads((evidence / "hermes/results.json").read_text()),
                dict(outcomes=[]),
            )
            self.assertFalse((evidence / "source-sha.txt").exists())


if __name__ == "__main__":
    unittest.main()
