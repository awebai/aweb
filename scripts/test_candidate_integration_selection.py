"""The candidate's integration stage runs the native journeys and the shared
guards, and not the released aw's lanes, which pair with the frozen registry
(docs/awid-controller-requests.md, "Rollout and measurement") and run in
main's gate."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Each with a command its recipe must run: a target kept by name with its
# recipe emptied is as missing as a removed one.
REQUIRED = {
    "test-channel-core-process-guard": "",
    "test-tmux-guard": "",
    "test-e2e-controls": "scripts/test_candidate_network.py",
    "test-federation-authority-e2e": "scripts/e2e-federation-authority.sh",
    "test-native-federation-e2e": "scripts/e2e/native_federation.py",
    "e2e-folio-wakes-native": "FOLIO_WAKES_NATIVE_ONLY=1 bash scripts/e2e-folio-wakes.sh",
}
# The released aw's lanes, by the target that runs each.
FROZEN = (
    "test-a2a-gateway-e2e",
    "test-channel-integration",
    "test-e2e",
    "test-e2e-oss-journey",
    "test-federation-e2e",
    "cli-e2e",
    "e2e-folio-wakes",
)
# The release context's federation journey on the release's server wheel.
RELEASE_ONLY = "test-federation-oss-e2e"


class IntegrationSelectionTests(unittest.TestCase):
    def integration(self, failure="", release_files=""):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "bin"
            binary.mkdir()
            make = binary / "make"
            make.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$1" >> "$CALLS"\n'
                '[ "$1" != "$FAIL_TARGET" ] || exit 23\n'
            )
            make.chmod(0o755)
            docker = binary / "docker"
            docker.write_text("#!/bin/sh\nexit 0\n")
            docker.chmod(0o755)
            env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"])
            env.update(
                CANDIDATE_LOG_DIR=str(root),
                CALLS=str(root / "calls"),
                FAIL_TARGET=failure,
                AWEB_CANDIDATE_RELEASE_FILES=release_files,
                BUILDX_BUILDER="fixture-only",
            )
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/candidate-suite.sh"), "integration"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            rows = dict(
                line.split("\t")[:2]
                for line in (root / "summary.tsv").read_text().splitlines()
            )
            return result, (root / "calls").read_text().splitlines(), rows

    def test_the_native_legs_and_shared_guards_run_and_the_frozen_lanes_do_not(self):
        result, calls, rows = self.integration()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for target in REQUIRED:
            self.assertIn(target, calls)
            self.assertEqual(rows[f"integration/{target}"], "PASSED")
        for target in (*FROZEN, RELEASE_ONLY):
            self.assertNotIn(target, calls)
        # The native federation journey follows the federation authority check.
        self.assertLess(
            calls.index("test-federation-authority-e2e"),
            calls.index("test-native-federation-e2e"),
        )

    def test_a_release_keeps_its_server_wheel_federation_journey(self):
        with tempfile.TemporaryDirectory() as release_files:
            result, calls, rows = self.integration(release_files=release_files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(RELEASE_ONLY, calls)
        self.assertEqual(rows[f"integration/{RELEASE_ONLY}"], "PASSED")
        for target in REQUIRED:
            self.assertIn(target, calls)

    def test_a_failing_leg_fails_the_stage_and_the_rest_still_report(self):
        for target in REQUIRED:
            with self.subTest(target=target):
                result, _, rows = self.integration(failure=target)
                self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
                self.assertEqual(rows[f"integration/{target}"], "FAILED")
                self.assertEqual(rows["integration"], "FAILED")
                self.assertEqual(rows["integration/test-oci-exact-publish"], "PASSED")

    def test_each_required_target_runs_its_command(self):
        for target, command in REQUIRED.items():
            with self.subTest(target=target):
                dry = subprocess.run(
                    ["make", "-n", target],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(dry.returncode, 0, dry.stderr)
                self.assertIn(command, dry.stdout)


if __name__ == "__main__":
    unittest.main()
