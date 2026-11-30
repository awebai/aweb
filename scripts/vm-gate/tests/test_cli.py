import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from vm_gate.cli import main
from test_source import GitFixture
from test_config import hashes


class CliTests(GitFixture, unittest.TestCase):
    # Reuse only the Git fixture, not its inherited source-admission test cases.
    def setUp(self):
        super().setUp()
        self.config = self.root / "operator.json"
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(
            json.dumps(
                {"observed": self.observed, "commands": hashes(), "dpkg": "fixture=1"}
            )
        )
        self.config.write_text(
            json.dumps(
                {
                    "state_root": str(self.root / "state"),
                    "ledger": str(self.root / "state/ledger.tsv"),
                    "snapshot_manifest": str(self.manifest),
                    "token_file": str(self.root / "credential"),
                    "owner": "seat",
                    "location": "location",
                    "datacenter": "datacenter",
                    "snapshot_id": 1,
                    "cap_eur": "150",
                    "seed_eur": "0",
                }
            )
        )
        self.calls = []
        self.uid = patch("os.geteuid", return_value=501)
        self.uid.start()
        self.addCleanup(self.uid.stop)

    def factory(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        raise AssertionError("provider must not be constructed")

    def invoke(self, *extra):
        return main(
            [
                "--config",
                str(self.config),
                "run",
                "--repo",
                str(self.repo),
                "--sha",
                self.sha,
                *extra,
            ],
            factory=self.factory,
            out=io.StringIO(),
        )

    def test_dirty_admission_precedes_provider_or_credential_read(self):
        (self.repo / "dirty").write_text("dirty")
        self.assertEqual(self.invoke(), 78)
        self.assertEqual(self.calls, [])

    def test_pin_admission_precedes_provider_or_credential_read(self):
        self.observed["go"] = "wrong"
        self.manifest.write_text(
            json.dumps(
                {"observed": self.observed, "commands": hashes(), "dpkg": "fixture=1"}
            )
        )
        self.assertEqual(self.invoke(), 78)
        self.assertEqual(self.calls, [])

    def test_command_syntax_refuses_before_provider(self):
        self.assertEqual(self.invoke("--command", "if then"), 78)
        self.assertEqual(self.calls, [])

    def test_invalid_stage_is_a_local_refusal(self):
        self.assertEqual(self.invoke("--stages", "unknown"), 78)
        self.assertEqual(self.calls, [])

    def test_valid_source_reaches_factory_and_gate_exit_is_returned(self):
        calls = []

        def factory(**kwargs):
            calls.append(kwargs)
            return SimpleNamespace(run=lambda: {"exit": 7, "infrastructure": None})

        status = main(
            [
                "--config",
                str(self.config),
                "run",
                "--repo",
                str(self.repo),
                "--sha",
                self.sha,
            ],
            factory=factory,
            out=io.StringIO(),
        )
        self.assertEqual(status, 7)
        self.assertEqual(calls[0]["source"]["sha"], self.sha)

    def test_harness_cli_bundles_the_requested_pilot_head_for_one_merak_guest(self):
        # The Git fixture has distinct local and main commits. Use the older
        # commit for the pilot and the current checkout for the gate tooling.
        from vm_gate.source import git

        config = json.loads(self.config.read_text())
        config["repo"] = str(self.repo)
        config["merak"] = {
            "platform": "linux/amd64",
            "harness_pilot_repo": str(self.repo),
            "manifest": str(self.manifest),
            "release_timeout_seconds": 14400,
            "harness_slot_seconds": {"measure": 300},
            "harness_cleanup_reserve_bytes": 100,
        }
        self.config.write_text(json.dumps(config))

        def factory(**kwargs):
            self.assertEqual(kwargs["args"].target, "merak")
            self.assertEqual(kwargs["command"], "python3 -m vm_gate.harness_guest")
            refs = git(
                self.repo,
                "bundle",
                "list-heads",
                str(kwargs["directory"] / "pilot.bundle"),
            ).stdout
            self.assertEqual(refs.split(), [self.main, "refs/heads/main"])
            self.assertEqual(kwargs["source"]["sha"], self.sha)
            self.assertNotEqual(kwargs["config"]["ledger"], config["ledger"])
            return SimpleNamespace(run=lambda: {"exit": 0})

        output = io.StringIO()
        status = main(
            [
                "--config",
                str(self.config),
                "harness",
                "measure",
                "--repo",
                str(self.repo),
                "--sha",
                self.main,
                "--guest-peak-bytes",
                "500",
                "--scale",
                "small",
                "--manifest-sha256",
                "a" * 64,
                "--scenario",
                "restore",
            ],
            factory=factory,
            out=output,
        )
        self.assertEqual(status, 0, output.getvalue())

    def test_root_operator_is_refused_before_provider(self):
        with patch("os.geteuid", return_value=0):
            self.assertEqual(self.invoke(), 78)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
