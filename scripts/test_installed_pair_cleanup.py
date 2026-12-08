#!/usr/bin/env python3
"""The gate's cleanup removes the run's staged installed pair: the pair is staged read-only by the real
stage_installed_pair.py, then the real cleanup runs as the wrapper's EXIT trap does, after a pass and after a
static failure. Docker is a stand-in that reports every owned resource absent; the files are real."""

import hashlib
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
        source = Path(tempfile.mkdtemp())
        environ = pair(source)
        before = snapshot(source)
        logs = Path(tempfile.mkdtemp())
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


if __name__ == "__main__":
    unittest.main()
