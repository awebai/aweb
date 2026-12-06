"""Controls for the attended customer-stack run's own verdict: a hold no one
releases ends as not attended, and a release credits only rows whose
readback names the run's own identities."""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_user_paths_gate import load


class AttendedStageVerdict(unittest.TestCase):
    def stage(self, directory):
        """The attended entry as a run imports it, over its own evidence."""
        env = dict(
            USER_PATHS_EVIDENCE=str(Path(directory) / "evidence"),
            AWEB_DOCKER_BIND_ROOT=directory,
            USER_PATHS_ATTENDED_IMAGE="aweb-user-paths-attended:control",
        )
        with mock.patch.dict(os.environ, env):
            sys.modules.pop("user_paths_stack", None)
            try:
                return load("user_paths_attended_stack")
            finally:
                sys.modules.pop("user_paths_stack", None)

    def test_a_hold_no_one_releases_ends_not_attended(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            started = time.monotonic()
            outcome = stage.hold(timeout=1, poll=0.1)
            self.assertLess(time.monotonic() - started, 5)
            self.assertEqual(outcome, "not attended")
            verdict = stage.conclude(outcome, keeps={}, readback={})
            self.assertEqual(verdict["status"], "NOT ATTENDED")
            self.assertEqual(verdict["credited"], [])
            summary = (stage.stack.EVIDENCE / "attended/summary.txt").read_text()
            self.assertTrue(summary.startswith("user-paths-attended NOT ATTENDED"))

    def test_a_release_credits_only_rows_the_run_itself_produced(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = self.stage(directory)
            stage.begin()
            stage.RELEASE.write_text("released by the run owner\n")
            self.assertEqual(stage.hold(timeout=5, poll=0.1), "released")
            # Released, but no person step ran: nothing to match.
            nothing = stage.conclude("released", keeps={}, readback={})
            self.assertEqual(nothing["credited"], [])
            self.assertEqual(nothing["status"], "FAILED")
            # A readback naming identities the run did not produce.
            keeps = dict(
                person="did:aw:run",
                machine="did:aw:run-machine",
                certificate_id="cert-run",
                team_id="crew:run.test",
            )
            own = dict(
                server_person=dict(
                    did_aw="did:aw:run",
                    certificate_id="cert-run",
                    verified_human="true",
                ),
                preflight_machine=dict(
                    id="did:aw:run-machine", immediate_parent="did:aw:run"
                ),
                preflight_membership=dict(
                    team_id="crew:run.test", certificate_id="cert-run", verified="true"
                ),
                preflight_team=dict(id="crew:run.test", verified="true"),
            )
            credited = stage.conclude("released", keeps=keeps, readback=own)
            self.assertEqual(len(credited["credited"]), len(stage.ROWS))
            self.assertEqual(credited["status"], "PASSED")
            # The same readback naming identities this run did not produce.
            foreign = json.loads(
                json.dumps(own)
                .replace("did:aw:run-machine", "did:aw:other-machine")
                .replace("did:aw:run", "did:aw:other")
                .replace("cert-run", "cert-other")
            )
            mismatched = stage.conclude("released", keeps=keeps, readback=foreign)
            self.assertEqual(mismatched["credited"], [])
            self.assertEqual(mismatched["status"], "FAILED")
            recorded = json.loads(
                (stage.stack.EVIDENCE / "attended/verdict.json").read_text()
            )
            self.assertEqual(recorded, mismatched)


if __name__ == "__main__":
    unittest.main()
