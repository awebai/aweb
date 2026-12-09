import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from vm_gate.errors import Infrastructure
from vm_gate.evidence import collect_archive

SHA = "a" * 40


class EvidenceTests(unittest.TestCase):
    def archive(self, files):
        memory = io.BytesIO()
        with tarfile.open(fileobj=memory, mode="w:gz") as t:
            for name, data in files.items():
                data = data.encode()
                item = tarfile.TarInfo(name)
                item.size = len(data)
                t.addfile(item, io.BytesIO(data))
        path = Path(self.tmp.name) / "evidence.tar.gz"
        path.write_bytes(memory.getvalue())
        return path

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_nested_fixture_pass_cannot_override_actual_sha_failure(self):
        main = f"tmp/aweb-candidate-gate-{SHA}-run/summary.tsv"
        other = "tmp/aweb-candidate-gate-" + ("b" * 40) + "-nested/summary.tsv"
        archive = self.archive(
            {
                main: (
                    "unit/test-server\tFAILED\ttest-egress/test-server/suite.log\t22s\texit 2\n"
                    "unit\tFAILED\tunit.log\t23s\t900s\n"
                ),
                other: "unit\tPASSED\tunit.log\t0s\t900s\n",
            }
        )
        result = collect_archive(archive, SHA, Path(self.tmp.name) / "unpacked")
        self.assertEqual(
            result["stages"],
            [{"stage": "unit", "status": "FAILED", "seconds": 23.0, "summary": main}],
        )
        self.assertTrue((Path(self.tmp.name) / "unpacked" / other).exists())
        self.assertEqual(
            result["targets"],
            [
                {
                    "stage": "unit",
                    "target": "test-server",
                    "status": "FAILED",
                    "seconds": 22.0,
                    "summary": main,
                    "log": "test-egress/test-server/suite.log",
                    "detail": "exit 2",
                }
            ],
        )

    def test_the_run_budget_and_a_stopped_stage_reach_the_summary(self):
        run = f"tmp/aweb-candidate-gate-{SHA}-run"
        archive = self.archive(
            {
                run + "/summary.tsv": (
                    "checks/test-shipping\tFAILED\tchecks.log\t40s\texit 2\n"
                    "checks\tFAILED\tchecks.log\t41s\t\n"
                    "unit\tSTOPPED\t-\t42s\tafter checks FAILED\n"
                ),
                run + "/budget.tsv": (
                    "cpus\t5.37\nmemory_mib\t22618\nsource\tcpus=input,memory=input\n"
                    "lane_share\tchecks\t0.5\nlane_share\tunit\t4.21\n"
                ),
                "tmp/aweb-candidate-gate-" + "b" * 40 + "-x/budget.tsv": "cpus\t1\n",
            }
        )
        result = collect_archive(archive, SHA, Path(self.tmp.name) / "out")
        self.assertEqual(
            result["budget"],
            {
                "cpus": 5.37,
                "memory_mib": 22618,
                "source": "cpus=input,memory=input",
                "lane_share": {"checks": 0.5, "unit": 4.21},
            },
        )
        stopped = [row for row in result["stages"] if row["stage"] == "unit"]
        self.assertEqual(stopped[0]["status"], "STOPPED")
        self.assertEqual(stopped[0]["seconds"], 42.0)

    def test_archive_cannot_write_outside_evidence_directory(self):
        archive = self.archive({"../escaped": "wrong"})
        with self.assertRaisesRegex(Infrastructure, "unsafe archive"):
            collect_archive(archive, SHA, Path(self.tmp.name) / "out")
        self.assertFalse((Path(self.tmp.name) / "escaped").exists())

    def test_summary_preserves_child_exit_beside_conservative_interruption(self):
        receipt = {"raw_exit": 143, "child_exit": 0, "signal": 15, "interrupted": True}
        archive = self.archive(
            {"var/log/vm-gate/supervisor-receipt.json": json.dumps(receipt)}
        )
        result = collect_archive(archive, SHA, Path(self.tmp.name) / "out")
        self.assertEqual(result["supervision"], receipt)

    def test_memory_uses_concurrent_current_sum_not_sum_of_individual_highwaters(self):
        samples = [
            {
                "meminfo_kib": {"MemTotal": 100, "MemAvailable": 50},
                "containers": [
                    {"memory.current": "10", "memory.peak": "100"},
                    {"memory.current": "20", "memory.peak": "200"},
                ],
            },
            {
                "meminfo_kib": {"MemTotal": 100, "MemAvailable": 40},
                "containers": [
                    {"memory.current": "5", "memory.peak": "100"},
                    {"memory.current": "35", "memory.peak": "200"},
                ],
            },
        ]
        archive = self.archive(
            {"var/log/vm-gate/memory.jsonl": "\n".join(json.dumps(s) for s in samples)}
        )
        result = collect_archive(archive, SHA, Path(self.tmp.name) / "out")
        self.assertEqual(
            result["memory"]["concurrent_cgroup_current_peak_sum_bytes"], 40
        )
        self.assertEqual(result["memory"]["host_sampled_used_peak_bytes"], 60 * 1024)

    def test_incomplete_last_memory_line_does_not_discard_completed_stage_evidence(
        self,
    ):
        memory = (
            json.dumps(
                {
                    "meminfo_kib": {"MemTotal": 100, "MemAvailable": 40},
                    "containers": [{"memory.current": "12"}],
                }
            )
            + '\n{"time":'
        )
        archive = self.archive(
            {
                f"tmp/aweb-candidate-gate-{SHA}/summary.tsv": "checks\tPASSED\tchecks.log\t1s\n",
                f"tmp/aweb-candidate-gate-{SHA}/checks.log": "completed checks\n",
                "var/log/vm-gate/memory.jsonl": memory,
            }
        )
        result = collect_archive(archive, SHA, Path(self.tmp.name) / "out")
        self.assertEqual(result["stages"][0]["status"], "PASSED")
        self.assertEqual(
            result["memory"]["concurrent_cgroup_current_peak_sum_bytes"], 12
        )
        self.assertEqual(result["memory"]["host_sample_errors"], 1)
        self.assertIsNone(result["memory"]["sample_completeness"][1]["expected"])


if __name__ == "__main__":
    unittest.main()


class BudgetedCollect(unittest.TestCase):
    """With a local budget guard, expansion is refused before any write when the declared members cannot fit,
    stops on host pressure with the partial files kept, and counts each member's actual bytes."""

    class Guard:
        def __init__(self, room, stop_after=None):
            self.room, self.stop_after, self.chunks = room, stop_after, 0
            self.stopped = False

        def require(self, nbytes, entries, what):
            from vm_gate.local_budget import LocalBudgetExceeded, allocated

            if allocated(nbytes, entries) > self.room:
                raise LocalBudgetExceeded(f"{what} does not fit")

        def check(self):
            from vm_gate.local_budget import PressureStop

            self.chunks += 1
            if self.stop_after is not None and self.chunks > self.stop_after:
                self.stopped = True
                raise PressureStop("scripted pressure")

    def archive(self, files):
        import io
        import tarfile
        import tempfile

        path = Path(tempfile.mkdtemp()) / "evidence.tar.gz"
        with tarfile.open(path, "w:gz") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return path

    def test_members_that_cannot_fit_are_refused_before_any_write(self):
        import tempfile
        from vm_gate.local_budget import LocalBudgetExceeded

        path = self.archive({"var/log/a": b"x" * 10000, "var/log/b": b"y" * 10000})
        destination = Path(tempfile.mkdtemp()) / "evidence"
        with self.assertRaises(LocalBudgetExceeded):
            collect_archive(path, "a" * 40, destination, guard=self.Guard(room=8192))
        self.assertFalse(destination.exists())

    def test_pressure_during_expansion_stops_and_keeps_the_partial_files(self):
        import tempfile
        from vm_gate.local_budget import PressureStop

        path = self.archive(
            {"var/log/a": b"x" * (3 * 1024 * 1024), "var/log/b": b"y" * 100}
        )
        destination = Path(tempfile.mkdtemp()) / "evidence"
        with self.assertRaises(PressureStop):
            collect_archive(
                path, "a" * 40, destination, guard=self.Guard(room=10**9, stop_after=1)
            )
        self.assertTrue((destination / "var/log/a").exists())
        self.assertFalse((destination / "var/log/b").exists())

    def test_a_guarded_expansion_that_fits_is_complete(self):
        import tempfile

        path = self.archive({"var/log/a": b"x" * 5000})
        destination = Path(tempfile.mkdtemp()) / "evidence"
        collect_archive(path, "a" * 40, destination, guard=self.Guard(room=10**9))
        self.assertEqual((destination / "var/log/a").read_bytes(), b"x" * 5000)
