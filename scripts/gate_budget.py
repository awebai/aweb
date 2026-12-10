#!/usr/bin/env python3
"""The aweb gate's CPU plan, from the release's one budget computation.

GATE_CPUS and GATE_MEMORY_MIB are the gate's budget: a release passes its
proportional share (CPUs may be fractional); a standalone gate measures the
Docker engine it runs on. The plan caps and weights no CPU; it sizes
workers.
GATE_LANES names the lanes that run after static (default: unit alone). The plan comes
from scripts/vm-gate/vm_gate/budget.py, weighted by candidate-gate/
measured-work.json. The budget sizes a run and is not a gate input: it stays
out of the ledger key and goes into the run's evidence.
"""

import importlib.util
import json
import math
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


budget = load("release_budget", "scripts/vm-gate/vm_gate/budget.py")
workers = load("server_worker_services", "server/tests/worker_services.py")
WORK = json.loads((ROOT / "candidate-gate/measured-work.json").read_text())


def lane_work(work, lanes):
    """Each lane's scheduling weight: its measured CPU-seconds, or, for a lane with no receipt yet, its declared
    prior (provisional_lanes): a measured reference lane's CPU-seconds times a positive finite scale, with a basis
    that says it is UNMEASURED. A prior is never measured work; the lane's first receipt replaces it."""
    measured, provisional = work["lanes"], work.get("provisional_lanes", {})
    both = sorted(set(measured) & set(provisional))
    if both:
        raise ValueError(f"lanes both measured and provisional: {both}")
    weights = {}
    for lane in lanes:
        if lane in measured:
            weights[lane] = measured[lane]
            continue
        if lane not in provisional:
            raise ValueError(f"no measured work for lanes {[lane]}")
        prior = provisional[lane]
        reference, scale = prior.get("reference_lane"), prior.get("scale")
        if reference not in measured:
            raise ValueError(f"{lane}'s prior names {reference!r}, not a measured lane")
        if type(scale) not in (int, float) or not math.isfinite(scale) or scale <= 0:
            raise ValueError(
                f"{lane}'s prior scale {scale!r} is not a positive finite number"
            )
        if not str(prior.get("basis", "")).startswith("UNMEASURED"):
            raise ValueError(f"{lane}'s prior must state that it is UNMEASURED")
        weights[lane] = measured[reference] * scale
    return weights


def plan(cpus, memory_mib, lanes):
    return budget.plan(
        cpus,
        memory_mib,
        lanes=lanes,
        work={**WORK, "lanes": {**WORK["lanes"], **lane_work(WORK, lanes)}},
        service_memory_mib=workers.service_memory_mib,
        max_workers=workers.MAX_WORKERS,
    )


def main():
    try:
        cpus, memory_mib, source = budget.budget_from(os.environ)
        lanes = os.environ.get("GATE_LANES", "unit").split()
        run = plan(cpus, memory_mib, lanes)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"gate budget refused: {error}", file=sys.stderr)
        return 2
    lines = [
        ("GATE_CPUS", cpus),
        ("GATE_MEMORY_MIB", memory_mib),
        ("GATE_BUDGET_SOURCE", source),
    ]
    for lane, lane_plan in sorted(run["lanes"].items()):
        name = lane.upper().replace("-", "_")
        lines.append(("GATE_LANE_SHARE_" + name, lane_plan["cpus"]))
    for lane in sorted(set(lanes) & set(WORK.get("provisional_lanes", {}))):
        prior = WORK["provisional_lanes"][lane]
        name = lane.upper().replace("-", "_")
        lines.append(
            ("GATE_LANE_PRIOR_" + name, f"{prior['reference_lane']},{prior['scale']}")
        )
    if "unit" in run:
        lines += [
            ("GATE_UNIT_CPUS", run["unit"]["cpus"]),
            ("GATE_UNIT_MEMORY_MIB", run["unit"]["memory_mib"]),
        ]
    for name, value in lines:
        print(f"{name}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
