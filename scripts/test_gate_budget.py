"""The gate's sizes come from its CPU and memory budget, and never exceed it."""

import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "gate_budget", ROOT / "scripts/gate_budget.py"
)
gate_budget = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate_budget)

worker_spec = importlib.util.spec_from_file_location(
    "worker_services", ROOT / "server/tests/worker_services.py"
)
worker_services = importlib.util.module_from_spec(worker_spec)
worker_spec.loader.exec_module(worker_services)

WORK = gate_budget.WORK


def run_budget(**env):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/gate_budget.py")],
        env=dict(os.environ, **env),
        capture_output=True,
        text=True,
        timeout=30,
    )


class BudgetTests(unittest.TestCase):
    def test_a_releases_fractional_share_is_the_budget(self):
        result = run_budget(
            GATE_CPUS="4.83",
            GATE_MEMORY_MIB="20333",
            GATE_LANES="checks user-paths unit artifacts integration",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dict(line.split("=", 1) for line in result.stdout.split())
        self.assertEqual(values["GATE_CPUS"], "4.83")
        self.assertEqual(values["GATE_BUDGET_SOURCE"], "cpus=input,memory=input")
        # The release's aweb share on merak gives unit 4.83 x 6510 / 9594.
        self.assertEqual(values["GATE_UNIT_CPUS"], "3.28")
        # No CPU setting is planned: every container runs at Docker's default.
        self.assertFalse(
            [n for n in values if "SHARES" in n or "WEIGHT" in n or "MAPPING" in n],
            values,
        )

    def test_no_cpu_cap_is_planned(self):
        result = run_budget(
            GATE_CPUS="12", GATE_MEMORY_MIB="51642", GATE_LANES="unit checks"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        names = {line.split("=", 1)[0] for line in result.stdout.split()}
        for cap in (
            "GATE_RUNNER_CPUS",
            "GATE_BUILDER_CPUS",
            "GATE_SIBLING_CPUS",
            "GATE_LANES_CONCURRENT",
        ):
            self.assertNotIn(cap, names)
        self.assertFalse(any(n.startswith("GATE_LANE_CPUS_") for n in names), names)

    def test_a_bad_budget_is_refused(self):
        for bad in ("0", "two", "-1", "1.5.2", "0.0"):
            with self.subTest(bad=bad):
                refused = run_budget(GATE_CPUS=bad, GATE_MEMORY_MIB="20000")
                self.assertEqual(refused.returncode, 2, bad)
                self.assertIn("GATE_CPUS", refused.stderr)


if __name__ == "__main__":
    unittest.main()


class ProvisionalLaneTests(unittest.TestCase):
    """A lane with no receipt yet is scheduled by a declared prior over a measured lane, never as measured work."""

    PRIOR = {
        "reference_lane": "integration",
        "scale": 1,
        "basis": "UNMEASURED: initial weight equal to integration",
    }

    def work(self, **provisional):
        return {**WORK, "provisional_lanes": provisional}

    def test_a_provisional_lane_is_weighted_by_its_measured_reference_times_its_scale(
        self,
    ):
        work = self.work(**{"installed-journeys": self.PRIOR})
        weights = gate_budget.lane_work(work, ["integration", "installed-journeys"])
        self.assertEqual(weights["installed-journeys"], WORK["lanes"]["integration"])
        half = gate_budget.lane_work(
            self.work(**{"installed-journeys": {**self.PRIOR, "scale": 0.5}}),
            ["installed-journeys"],
        )
        self.assertEqual(half["installed-journeys"], WORK["lanes"]["integration"] * 0.5)

    def test_the_real_declaration_schedules_the_installed_lane_and_records_its_prior(
        self,
    ):
        result = run_budget(
            GATE_CPUS="12",
            GATE_MEMORY_MIB="61440",
            GATE_LANES="checks user-paths installed-journeys unit artifacts integration",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = dict(line.split("=", 1) for line in result.stdout.splitlines())
        self.assertIn("GATE_LANE_SHARE_INSTALLED_JOURNEYS", lines)
        self.assertEqual(lines["GATE_LANE_PRIOR_INSTALLED_JOURNEYS"], "integration,1")
        self.assertNotIn("installed-journeys", WORK["lanes"])
        self.assertTrue(
            WORK["provisional_lanes"]["installed-journeys"]["basis"].startswith(
                "UNMEASURED"
            )
        )

    def test_a_bad_prior_is_refused(self):
        bad = (
            {**self.PRIOR, "reference_lane": "nowhere"},
            {**self.PRIOR, "reference_lane": "installed-journeys"},
            {**self.PRIOR, "scale": 0},
            {**self.PRIOR, "scale": float("inf")},
            {**self.PRIOR, "scale": True},
            {**self.PRIOR, "basis": "measured"},
        )
        for prior in bad:
            with self.assertRaises(ValueError):
                gate_budget.lane_work(
                    self.work(**{"installed-journeys": prior}), ["installed-journeys"]
                )

    def test_a_lane_both_measured_and_provisional_or_neither_is_refused(self):
        with self.assertRaises(ValueError):
            gate_budget.lane_work(self.work(integration=self.PRIOR), ["integration"])
        with self.assertRaises(ValueError):
            gate_budget.lane_work(self.work(), ["installed-journeys"])
        result = run_budget(GATE_CPUS="4", GATE_MEMORY_MIB="8192", GATE_LANES="nowhere")
        self.assertEqual(result.returncode, 2)
