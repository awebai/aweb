import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from vm_gate.cli import main
from vm_gate.errors import Refused
from test_source import GitFixture
from test_config import hashes


class CliFixture(GitFixture):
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

    def invoke(self, *extra, out=None):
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
            out=out if out is not None else io.StringIO(),
        )


class CliTests(CliFixture, unittest.TestCase):
    def test_merak_slot_admission_precedes_the_merak_manifest(self):
        config = json.loads(self.config.read_text())
        config["merak"] = {
            "manifest": str(self.root / "absent-merak-manifest.json"),
            "memory_classes": {"package": "bounded"},
            "slots": {"1": {"cpus": 4, "memory_mib": 14336}},
        }
        self.config.write_text(json.dumps(config))
        for args, reason in (
            (["--command", "make test-unit"], "requires a Merak memory class"),
            (
                ["--merak-memory-class", "package", "--command", "make test-unit"],
                "snapshot manifest is unavailable",
            ),
            (["--merak-memory-class", "package"], "requires the whole host"),
            (
                ["--merak-memory-class", "package", "--stages", "integration"],
                "stages require the whole host",
            ),
            (
                ["--merak-memory-class", "package", "--stages", "installed-journeys"],
                "stages require the whole host",
            ),
        ):
            with self.subTest(args=args):
                output = io.StringIO()
                self.assertEqual(
                    self.invoke(
                        "--target", "merak", "--merak-slot", "1", *args, out=output
                    ),
                    Refused.exit_code,
                )
                self.assertIn(reason, json.loads(output.getvalue())["error"])
        self.assertEqual(self.calls, [])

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

    def test_image_archive_requires_project_before_provider(self):
        out = io.StringIO()
        archive = self.root / "selected.oci.tar"
        status = self.invoke("--image-archive", str(archive), out=out)
        self.assertEqual(status, 78, out.getvalue())
        self.assertEqual(self.calls, [])
        error = json.loads(out.getvalue())["error"]
        self.assertIn("--image-archive", error)
        self.assertIn("need --project", error)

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


class PairFixture(CliFixture):
    """A merak target and an admitted pair, with a recording runtime factory."""

    def setUp(self):
        super().setUp()
        from test_installed_pair import write_pair

        config = json.loads(self.config.read_text())
        config["merak"] = {
            "platform": "linux/amd64",
            "manifest": str(self.manifest),
            "release_timeout_seconds": 14400,
        }
        self.config.write_text(json.dumps(config))
        self.pair = self.root / "pair"
        self.pin = write_pair(self.pair)
        self.runs = []

    def run_factory(self, **kwargs):
        self.runs.append(kwargs)
        return SimpleNamespace(run=lambda: {"exit": 0, "infrastructure": None})

    def run_with(self, *extra):
        out = io.StringIO()
        status = main(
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
            factory=self.run_factory,
            out=out,
        )
        return status, json.loads(out.getvalue())


class CandidatePairTests(PairFixture, unittest.TestCase):
    """The ordinary aweb candidate route on merak carries an admitted installed pair: admitted before any
    machine, placed read-only and rechecked in the guest, its four pins given to the gate."""

    def test_the_admitted_pair_is_placed_rechecked_and_given_to_the_gate(self):
        from vm_gate import release

        status, result = self.run_with(
            "--target",
            "merak",
            "--pair",
            str(self.pair),
            "--pair-receipt-sha256",
            self.pin,
        )
        self.assertEqual(status, 0, result)
        command = self.runs[0]["command"]
        self.assertTrue(command.endswith("make candidate-gate"))
        for name in (
            "DIR",
            "RECEIPT_SHA256",
            "EXECUTABLE_SHA256",
            "ARCHIVE_SHA256",
            "INSTALLER_SHA256",
        ):
            self.assertIn(f"AWEB_GATE_PAIR_{name}=", command)
        self.assertLess(command.index("sha256sum -c"), command.index("export"))
        executor = self.runs[0]["executor_factory"]
        self.assertIs(executor.func, release.PairExecutor)
        self.assertNotIn("directory", result["installed_pair"])
        self.assertEqual(result["installed_pair"]["receipt"]["sha256"], self.pin)

    def test_without_a_pair_the_route_is_unchanged(self):
        status, _ = self.run_with("--target", "merak")
        self.assertEqual(status, 0)
        self.assertEqual(self.runs[0]["command"], "make candidate-gate")
        self.assertNotIn("executor_factory", self.runs[0])

    def test_a_partial_wrong_or_misplaced_pair_is_refused_before_any_machine(self):
        for extra in (
            ("--target", "merak", "--pair", str(self.pair)),
            ("--target", "merak", "--pair-receipt-sha256", self.pin),
            (
                "--target",
                "merak",
                "--pair",
                str(self.pair),
                "--pair-receipt-sha256",
                "0" * 64,
            ),
            (
                "--target",
                "hetzner",
                "--pair",
                str(self.pair),
                "--pair-receipt-sha256",
                self.pin,
            ),
            (
                "--target",
                "merak",
                "--command",
                "make test-cli",
                "--pair",
                str(self.pair),
                "--pair-receipt-sha256",
                self.pin,
            ),
        ):
            status, result = self.run_with(*extra)
            self.assertEqual(status, Refused.exit_code, extra)
            self.assertEqual(result["infrastructure"], Refused.classification, extra)
        self.assertEqual(self.runs, [])

    def test_the_pair_executor_places_the_pair_after_the_ordinary_preparation(self):
        from unittest.mock import patch as patched
        from vm_gate import release
        from vm_gate.executor import Executor
        from test_installed_pair import PairTransport

        admitted = release.admit_pair(self.pair, self.pin, "linux/amd64")
        transport = PairTransport()
        executor = release.PairExecutor(
            {}, self.root, {}, "make candidate-gate", None, pair=admitted
        )
        executor.run = lambda command, name=None: transport.commands.append(command)
        executor.upload = lambda source, target, **kw: transport.copies.append(
            (source, target)
        )
        with patched.object(Executor, "prepare", lambda self, server, timeout: None):
            executor.prepare({}, 30)
        self.assertIn("chmod 0555 /opt/vm-gate/release-files/pair", transport.commands)
        self.assertEqual(
            sorted(Path(t).name for _, t in transport.copies),
            sorted(name for name, _, _ in release.pair_files(admitted)),
        )


class InstalledHeadTests(PairFixture, unittest.TestCase):
    """A head that declares installed-journeys: a run selecting it needs its admitted pair before any machine;
    a focused selection without it, or a legacy head, keeps its no-pair route."""

    def setUp(self):
        super().setUp()
        from test_source import git

        stages = (
            "static checks user-paths installed-journeys unit artifacts integration"
        )
        (self.repo / "scripts/candidate-suite.sh").write_text(
            f'all_stages="{stages}"\n'
        )
        (self.repo / "scripts/candidate-docker-gate.sh").write_text(
            f'CANDIDATE_STAGES="{stages}"\n'
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "installed-journeys")
        self.sha = git(self.repo, "rev-parse", "HEAD")

    def test_a_default_run_without_a_pair_is_refused_before_any_machine(self):
        status, result = self.run_with("--target", "merak")
        self.assertEqual(status, Refused.exit_code, result)
        self.assertIn("installed-journeys", result["error"])
        self.assertEqual(self.runs, [])

    def test_with_its_pair_the_default_run_reaches_the_gate(self):
        status, result = self.run_with(
            "--target",
            "merak",
            "--pair",
            str(self.pair),
            "--pair-receipt-sha256",
            self.pin,
        )
        self.assertEqual(status, 0, result)
        self.assertTrue(self.runs[0]["command"].endswith("make candidate-gate"))

    def with_cases(self):
        from test_source import git

        (self.repo / "scripts/e2e").mkdir(parents=True)
        (self.repo / "scripts/e2e/installed_cases.py").write_text(
            'OTHER = ["z"]\nREQUIRED_CASES = [\n    "w1",\n    "k",\n]\n'
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "installed cases")
        self.sha = git(self.repo, "rev-parse", "HEAD")

    def one_case(self, case="k", stages="installed-journeys", extra=()):
        pair = ("--pair", str(self.pair), "--pair-receipt-sha256", self.pin)
        return self.run_with(
            "--target",
            "merak",
            "--stages",
            stages,
            "--installed-case",
            case,
            *pair,
            *extra,
        )

    def test_one_installed_case_reaches_the_gate_and_the_receipt(self):
        self.with_cases()
        status, result = self.one_case()
        self.assertEqual(status, 0, result)
        self.assertTrue(
            self.runs[0]["command"].endswith(
                "\nAWEB_GATE_INSTALLED_CASE=k "
                "AWEB_CANDIDATE_STAGES=installed-journeys make candidate-gate"
            )
        )
        self.assertEqual(result["installed_case"], "k")

    def test_without_a_case_the_receipt_and_command_name_none(self):
        self.with_cases()
        status, result = self.run_with(
            "--target",
            "merak",
            "--pair",
            str(self.pair),
            "--pair-receipt-sha256",
            self.pin,
        )
        self.assertEqual(status, 0, result)
        self.assertNotIn("installed_case", result)
        self.assertNotIn("INSTALLED_CASE", self.runs[0]["command"])

    def test_a_case_the_head_does_not_declare_is_refused_before_any_machine(self):
        # A head that predates the selection would ignore the case and run all of them.
        status, result = self.one_case()
        self.assertEqual(status, Refused.exit_code, result)
        self.assertIn("--installed-case", result["error"])
        self.with_cases()
        for case in ("", "z", "K", "k w1", "k;true"):
            with self.subTest(case=case):
                status, result = self.one_case(case)
                self.assertEqual(status, Refused.exit_code, result)
                self.assertIn("--installed-case", result["error"])
        self.assertEqual(self.runs, [])

    def test_a_case_goes_only_with_the_installed_lane_alone(self):
        self.with_cases()
        for stages in ("static installed-journeys", "static"):
            with self.subTest(stages=stages):
                status, result = self.one_case(stages=stages)
                self.assertEqual(status, Refused.exit_code, result)
                self.assertIn("--installed-case", result["error"])
        for extra in (
            ("--target", "merak", "--installed-case", "k"),
            ("--target", "merak", "--command", "true", "--installed-case", "k"),
            ("--project", "aweb", "--receipt", "r", "--installed-case", "k"),
        ):
            with self.subTest(extra=extra):
                status, result = self.run_with(*extra)
                self.assertEqual(status, Refused.exit_code, result)
                self.assertIn("--installed-case", result["error"])
        self.assertEqual(self.runs, [])

    def test_a_selection_without_the_installed_lane_needs_no_pair(self):
        status, result = self.run_with("--target", "merak", "--stages", "static checks")
        self.assertEqual(status, 0, result)
        self.assertEqual(
            self.runs[0]["command"],
            "AWEB_CANDIDATE_STAGES='static checks' make candidate-gate",
        )


class NamedInstalledHeadTests(PairFixture, unittest.TestCase):
    """A head that runs installed-journeys only when named: a full run needs no pair, a named one does."""

    def setUp(self):
        super().setUp()
        from test_source import git

        six = "static checks user-paths unit artifacts integration"
        (self.repo / "scripts/candidate-suite.sh").write_text(
            f'all_stages="{six}"\nnamed_stages="installed-journeys"\n'
        )
        (self.repo / "scripts/candidate-docker-gate.sh").write_text(
            f'CANDIDATE_STAGES="{six}"\nNAMED_STAGES="installed-journeys"\n'
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "named installed-journeys")
        self.sha = git(self.repo, "rev-parse", "HEAD")

    def test_a_full_run_needs_no_pair(self):
        status, result = self.run_with("--target", "merak")
        self.assertEqual(status, 0, result)
        self.assertEqual(self.runs[0]["command"], "make candidate-gate")

    def test_the_named_stage_needs_its_pair_and_runs_with_it(self):
        named = ("--target", "merak", "--stages", "installed-journeys")
        status, result = self.run_with(*named)
        self.assertEqual(status, Refused.exit_code, result)
        self.assertIn("--pair", result["error"])
        self.assertEqual(self.runs, [])
        status, result = self.run_with(
            *named, "--pair", str(self.pair), "--pair-receipt-sha256", self.pin
        )
        self.assertEqual(status, 0, result)
        self.assertTrue(
            self.runs[0]["command"].endswith(
                "AWEB_CANDIDATE_STAGES=installed-journeys make candidate-gate"
            )
        )


class IndexedRebindingHeadTests(PairFixture, unittest.TestCase):
    """An indexed write to a selector after its literal is refused before any machine."""

    def setUp(self):
        super().setUp()
        from test_source import git

        six = "static checks user-paths unit artifacts integration"
        seven = "static checks user-paths installed-journeys unit artifacts integration"
        (self.repo / "scripts/candidate-suite.sh").write_text(
            f"all_stages=\"{six}\"\nall_stages[0]='{seven}'\n"
        )
        (self.repo / "scripts/candidate-docker-gate.sh").write_text(
            f"CANDIDATE_STAGES=\"{six}\"\nCANDIDATE_STAGES[0]='{seven}'\n"
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "indexed rebinding")
        self.sha = git(self.repo, "rev-parse", "HEAD")

    def test_default_and_train_runs_are_refused_with_no_runtime(self):
        for extra in (
            ("--target", "merak"),
            (
                "--target",
                "merak",
                "--intent",
                "train",
                "--pair",
                str(self.pair),
                "--pair-receipt-sha256",
                self.pin,
            ),
        ):
            status, result = self.run_with(*extra)
            self.assertEqual(status, Refused.exit_code, (extra, result))
        self.assertEqual(self.runs, [])


class RebindingHeadTests(PairFixture, unittest.TestCase):
    """A head that rebinds a selector in another spelling is refused before any machine, with or without a pair,
    whatever the first literal says."""

    def setUp(self):
        super().setUp()
        from test_source import git

        six = "static checks user-paths unit artifacts integration"
        seven = "static checks user-paths installed-journeys unit artifacts integration"
        (self.repo / "scripts/candidate-suite.sh").write_text(
            f"all_stages=\"{six}\"\nall_stages='{seven}'\n"
        )
        (self.repo / "scripts/candidate-docker-gate.sh").write_text(
            f"CANDIDATE_STAGES=\"{six}\"\nexport CANDIDATE_STAGES='{seven}'\n"
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "rebinding")
        self.sha = git(self.repo, "rev-parse", "HEAD")

    def test_default_and_train_runs_are_refused_with_no_runtime(self):
        for extra in (
            ("--target", "merak"),
            (
                "--target",
                "merak",
                "--intent",
                "train",
                "--pair",
                str(self.pair),
                "--pair-receipt-sha256",
                self.pin,
            ),
        ):
            status, result = self.run_with(*extra)
            self.assertEqual(status, Refused.exit_code, (extra, result))
            self.assertIn("binds", result["error"])
        self.assertEqual(self.runs, [])
