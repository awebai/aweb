#!/usr/bin/env python3
"""The gate's cleanup removes the run's staged installed pair: the pair is staged read-only by the real
stage_installed_pair.py, then the real cleanup runs as the wrapper's EXIT trap does, after a pass and after a
static failure. Docker is a stand-in that reports every owned resource absent; the files are real."""

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_installed_lane import pair  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = r"""
set -uo pipefail
source "$ROOT/scripts/candidate-cleanup.sh"
resource_label=fixture
runner_name=fixture-runner
IMAGE=fixture-absent
suite_projects=(fixture)
buildx_config="$LOG_DIR/buildx"
work="$LOG_DIR/aweb-candidate-work.fixture"
docker_bind_root="$work/docker-bind"
mkdir -p "$docker_bind_root"
: > "$LOG_DIR/owned-resources.tsv"
printf '{}\n' > "$LOG_DIR/host-before.json"
installed_pair="$docker_bind_root/installed-pair"
python3 "$ROOT/scripts/stage_installed_pair.py" stage "$PAIR" "$installed_pair" >/dev/null || exit 9
if [[ "$NEIGHBOUR" == 1 ]]; then
  mkdir "$work/held"
  : > "$work/held/file"
  chmod 0555 "$work/held"
fi
python3() { return 0; }
docker() {
  case "$1" in
    ps|images|info) return 0 ;;
    network|volume) [[ "$2" == ls ]] ;;
    *) return 1 ;;
  esac
}
cleanup "$STATUS"
"""


def snapshot(directory: Path) -> dict:
    return {
        path.name: (
            hashlib.sha256(path.read_bytes()).hexdigest(),
            stat.S_IMODE(path.stat().st_mode),
        )
        for path in sorted(directory.iterdir())
    }


class InstalledPairCleanup(unittest.TestCase):
    def cleanup(self, status: int, neighbour: bool = False):
        source = Path(self.enterContext(tempfile.TemporaryDirectory()))
        environ = pair(source)
        before = snapshot(source)
        logs = Path(self.enterContext(tempfile.TemporaryDirectory()))
        work = logs / "aweb-candidate-work.fixture"
        self.addCleanup(
            lambda: subprocess.run(["chmod", "-R", "u+w", str(logs)], check=False)
        )
        result = subprocess.run(
            ["bash", "-c", SCRIPT],
            env=dict(
                os.environ,
                **environ,
                ROOT=str(ROOT),
                LOG_DIR=str(logs),
                PAIR=str(source),
                STATUS=str(status),
                NEIGHBOUR=str(int(neighbour)),
            ),
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 9, result.stderr)
        self.assertEqual(snapshot(source), before)
        verdict = (logs / "wrapper-verdict.log").read_text(encoding="utf-8")
        failures = [
            line
            for line in (logs / "owned-resources.tsv").read_text().splitlines()
            if line.startswith("cleanup-failure\t")
        ]
        return result, verdict, failures, work

    def test_a_passed_run_removes_its_staged_pair(self):
        result, verdict, failures, work = self.cleanup(0)
        self.assertEqual(verdict, "candidate gate cleanup PASSED\n", result.stderr)
        self.assertEqual(failures, [])
        self.assertFalse(work.exists())
        self.assertEqual(result.returncode, 0)

    def test_a_static_failure_removes_its_staged_pair_and_keeps_its_status(self):
        result, verdict, failures, work = self.cleanup(2)
        self.assertEqual(verdict, "candidate gate cleanup PASSED\n", result.stderr)
        self.assertEqual(failures, [])
        self.assertFalse(work.exists())
        self.assertEqual(result.returncode, 2)

    def test_an_unremovable_neighbour_still_fails_cleanup(self):
        result, verdict, failures, work = self.cleanup(0, neighbour=True)
        self.assertEqual(verdict, "candidate gate cleanup FAILED\n", result.stderr)
        self.assertEqual(failures, ["cleanup-failure\twork directory not removed"])
        self.assertTrue((work / "held" / "file").exists())
        self.assertNotEqual(result.returncode, 0)


# A Docker engine whose containers live in a JSON state file, so the person package reader that installed_images
# creates is the one the gate's own cleanup later selects, removes and reads back.
ENGINE = r"""#!/usr/bin/env python3
import json, os, sys
state_path = os.environ["DOCKER_STATE"]
state = json.load(open(state_path))
argv = sys.argv[1:]
def save():
    json.dump(state, open(state_path, "w"))
def labelled(spec):
    return [c for c in state["containers"] if spec in c["labels"]]
def find(ref):
    return [c for c in state["containers"] if ref in (c["id"], c["name"])]
if argv[0] == "create":
    labels = [argv[i + 1] for i, a in enumerate(argv) if a == "--label"]
    name = argv[argv.index("--name") + 1]
    state["containers"].append({"id": "c%04d" % len(state["containers"]), "name": name, "labels": labels})
    save(); print(state["containers"][-1]["id"]); sys.exit(0)
if argv[0] == "rm":
    gone = [c for c in find(argv[-1]) if not state.get("unremovable")]
    state["containers"] = [c for c in state["containers"] if c not in gone]
    save(); sys.exit(0 if gone else 1)
if argv[0] == "ps":
    spec = argv[argv.index("--filter") + 1].removeprefix("label=")
    field = "name" if "--format" in argv else "id"
    print("\n".join(c[field] for c in labelled(spec))); sys.exit(0)
if argv[:2] == ["container", "inspect"]:
    sys.exit(0 if find(argv[-1]) else 1)
if argv[0] in ("network", "volume", "images", "info", "buildx"):
    sys.exit(0)
if argv[:2] == ["image", "inspect"]:
    sys.exit(1)
sys.exit(2)
"""

CLEANUP = r"""
set -uo pipefail
source "$ROOT/scripts/candidate-cleanup.sh"
resource_label="$RUN_LABEL"
runner_name=fixture-runner
IMAGE=fixture-absent
suite_projects=(fixture)
buildx_config="$LOG_DIR/buildx"
work="$LOG_DIR/aweb-candidate-work.fixture"
mkdir -p "$work"
: > "$LOG_DIR/owned-resources.tsv"
printf '{}\n' > "$LOG_DIR/host-before.json"
python3() { return 0; }
cleanup 0
"""


class ReaderCleanup(unittest.TestCase):
    """The lane's person package reader, created as its budget runs out, is removed by the gate's surviving
    cleanup through the run's own label; an unremovable reader keeps that cleanup red."""

    def reader_left_by_the_lane(self, unremovable: bool):
        sys.path.insert(0, str(ROOT / "scripts" / "e2e"))
        import installed_images as images

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        engine = root / "bin" / "docker"
        engine.parent.mkdir()
        engine.write_text(ENGINE, encoding="utf-8")
        engine.chmod(0o755)
        state = root / "state.json"
        state.write_text(
            json.dumps({"containers": [], "unremovable": unremovable}), encoding="utf-8"
        )
        env = dict(
            os.environ,
            PATH=f"{engine.parent}{os.pathsep}{os.environ['PATH']}",
            DOCKER_STATE=str(state),
        )

        def engine_run(argv, **kwargs):
            return subprocess.run(argv, env=env, **kwargs)

        class Clock:
            # The create starts inside the budget; every later call finds it spent.
            ticks = iter([0, 200, 200, 200, 200])

            def monotonic(self):
                return next(self.ticks)

        out = root / "images"
        out.mkdir()
        bounded = images.bounded(engine_run, 100, Clock())
        with self.assertRaises(images.BuildFailed) as raised:
            images.person_packages(
                "sha256:" + "a" * 64,
                out,
                bounded,
                {"AWEB_CANDIDATE_RESOURCE_LABEL": "gate-run"},
            )
        self.assertIn("absence is unknown", str(raised.exception))
        self.assertEqual(len(json.loads(state.read_text())["containers"]), 1)
        logs = root / "logs"
        logs.mkdir()
        cleaned = subprocess.run(
            ["bash", "-c", CLEANUP],
            env=dict(env, ROOT=str(ROOT), LOG_DIR=str(logs), RUN_LABEL="gate-run"),
            capture_output=True,
            text=True,
        )
        verdict = (logs / "wrapper-verdict.log").read_text(encoding="utf-8")
        return cleaned, verdict, json.loads(state.read_text())["containers"]

    def test_the_gate_s_cleanup_removes_a_reader_the_lane_could_not(self):
        cleaned, verdict, left = self.reader_left_by_the_lane(unremovable=False)
        self.assertEqual(verdict, "candidate gate cleanup PASSED\n", cleaned.stderr)
        self.assertEqual(left, [])

    def test_an_unremovable_reader_keeps_the_gate_s_cleanup_red(self):
        cleaned, verdict, left = self.reader_left_by_the_lane(unremovable=True)
        self.assertEqual(verdict, "candidate gate cleanup FAILED\n", cleaned.stderr)
        self.assertEqual(len(left), 1)


if __name__ == "__main__":
    unittest.main()
