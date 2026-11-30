"""A unit suite's failure ends at its worker, even when peers keep running."""

import importlib.util
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "isolated_docker_gate", Path(__file__).with_name("docker.py")
)
docker_gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docker_gate)


class UnitSuiteTiming(TestCase):
    def test_start_failure_ends_before_blocked_peer(self):
        peer_started = Event()
        release_peer = Event()
        failure_ended = Event()
        plan = {
            "workers": {},
            "serial_slots": 2,
            "cpu_seconds": {"test-awid": 2, "test-cli": 1},
        }
        args = SimpleNamespace(suites=list(plan["cpu_seconds"]))
        real_mark = docker_gate.mark_timing

        def start_runner(token, dns_ip, image, workers, name, pairs, evidence):
            if name == "test-awid":
                raise RuntimeError("planted runner start failure")
            peer_started.set()
            if not release_peer.wait(10):
                raise RuntimeError("peer never released by test")
            raise RuntimeError("peer finished")

        def mark(path, kind, name, event, detail=""):
            real_mark(path, kind, name, event, detail)
            if (kind, name, event) == ("unit-suite", "test-awid", "end"):
                failure_ended.set()

        with (
            TemporaryDirectory() as temporary,
            patch.object(docker_gate, "unit_plan", return_value=plan),
            patch.object(docker_gate, "start_runner", side_effect=start_runner),
            patch.object(docker_gate, "mark_timing", side_effect=mark),
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            evidence = Path(temporary)
            result = executor.submit(
                docker_gate.run_concurrent_suites,
                args,
                "token",
                "dns",
                "image",
                evidence,
                [],
            )
            try:
                self.assertTrue(peer_started.wait(5))
                self.assertTrue(
                    failure_ended.wait(2), "failure end waited for its peer"
                )
                events = [
                    row.split("\t")[2:]
                    for row in (evidence / "timing.tsv").read_text().splitlines()
                ]
                self.assertIn(["unit-suite", "test-awid", "end", "exit=70"], events)
                self.assertFalse(
                    any(event[1:3] == ["test-cli", "end"] for event in events)
                )
            finally:
                release_peer.set()
            self.assertEqual(result.result(timeout=5), 70)
