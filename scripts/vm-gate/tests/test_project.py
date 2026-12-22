"""One project's gate for its release command: admission, guest inputs and the flat receipt."""

import hashlib
import io
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from vm_gate import project, release
from vm_gate.cli import main
from vm_gate.errors import Infrastructure, Refused
from test_config import hashes
from test_release import PRE_JOURNEY_GATE, CloudFixture, commit, journey_gate
from test_source import git
from test_images import QualifyingRun

# Cloud's gate takes the image index; the launcher resolves its amd64 member.
INDEX = "ghcr.io/awebai/ac@sha256:" + "a" * 64
MEMBER_DIGEST = "sha256:" + "b" * 64


# The pilot's release image index, in its own repository.
PILOT_INDEX = "ghcr.io/awebai/awebai-org@sha256:" + "c" * 64
# The package an earlier product published; the pilot never ships there.
OLD_PILOT_INDEX = "ghcr.io/awebai/aweb-cloud@sha256:" + "c" * 64
PILOT_STAGES = ("tool-image", "checks", "storage", "image")

# One real aweb-cloud receipt, written by project_job with only the machine
# faked; the pilot's release tests load it as their launcher stand-in.
AWEB_CLOUD_RECEIPT_FIXTURE = (
    Path(__file__).resolve().parent / "fixtures/aweb-cloud-release-receipt.json"
)

# One real ac receipt, written by project_job with only the machine faked. Cloud's
# release tests load it as their launcher stand-in, so a format change here fails
# there too; the test below keeps it equal in form to what project_job writes.
AC_RECEIPT_FIXTURE = (
    Path(__file__).resolve().parent / "fixtures/ac-release-receipt.json"
)


def form(value):
    """A receipt value's format: per-run values become their kind, fixed values stay."""
    if isinstance(value, dict):
        return {key: form(item) for key, item in value.items()}
    if isinstance(value, list):
        return [form(item) for item in value]
    if isinstance(value, str):
        for kind, pattern in (
            ("<digest>", r"sha256:[0-9a-f]{64}"),
            ("<commit>", r"[0-9a-f]{40}"),
            ("<run>", r"vm-[0-9a-f]{32}"),
            ("<path>", r"/\S+"),
        ):
            if re.fullmatch(pattern, value):
                return kind
    return value


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ProjectJob(CloudFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(
            json.dumps(
                {"observed": self.observed, "commands": hashes(), "dpkg": "fixture=1"}
            )
        )
        self.key = self.root / "hermes-key"
        self.key.write_text("test-only")
        self.key.chmod(0o600)
        self.files = self.root / "dist"
        self.files.mkdir()
        self.wheel = b"built aweb wheel"
        (self.files / "aweb-1.27.55-py3-none-any.whl").write_bytes(self.wheel)
        (self.files / "aweb-1.27.55.tar.gz").write_bytes(b"built aweb sdist")
        self.shipped = {
            "aweb-1.27.55-py3-none-any.whl": digest(self.wheel),
            "aweb-1.27.55.tar.gz": digest(b"built aweb sdist"),
        }
        self.config = self.root / "operator.json"
        self.config.write_text(
            json.dumps(
                {
                    "repo": str(self.repo),
                    "state_root": str(self.root / "state"),
                    "ledger": str(self.root / "state/ledger.tsv"),
                    "snapshot_manifest": str(self.manifest),
                    "token_file": str(self.root / "no-token"),
                    "owner": "seat",
                    "location": "location",
                    "snapshot_id": 1,
                    "hermes_key_file": str(self.key),
                    "merak": {
                        "manifest": str(self.manifest),
                        "platform": "linux/amd64",
                        "release_timeout_seconds": 9000,
                    },
                    "antares": {
                        "platform": "linux/arm64",
                        "backend": "native",
                        "root": str(self.root / "antares-jobs"),
                        "release_timeout_seconds": 9000,
                    },
                }
            )
        )
        self.receipt = self.root / "receipt.json"
        self.calls = []
        self.evidence = {}
        uid = patch("os.geteuid", return_value=501)
        uid.start()
        self.addCleanup(uid.stop)

    def runtime(self, **kwargs):
        """A machine that leaves exactly the evidence files in self.evidence."""
        self.calls.append(kwargs)
        evidence = kwargs["directory"] / "evidence"
        files = self.evidence

        class Runtime:
            def run(self):
                for relative, text in files.items():
                    path = evidence / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
                return {"exit": 0, "infrastructure": None, "error": None}

        return Runtime()

    def invoke(self, project_name, *extra, sha=None, repo=None):
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                project_name,
                "--repo",
                str(repo or (self.repo if project_name == "aweb" else self.cloud)),
                "--sha",
                sha or (self.sha if project_name == "aweb" else self.cloud_sha),
                "--intent",
                "train",
                "--machine",
                "merak",
                "--receipt",
                str(self.receipt),
                *extra,
            ],
            factory=self.runtime,
            out=io.StringIO(),
        )
        return code, json.loads(self.receipt.read_text())

    # aweb

    def aweb_evidence(self, *, rebuilt=None, wheels=True, suite="0"):
        rebuilt = self.shipped if rebuilt is None else rebuilt
        self.evidence = {
            "var/log/vm-gate/release/aweb/exit": suite + "\n",
            "var/log/vm-gate/release/aweb/rebuilt.json": json.dumps(rebuilt),
            "var/log/vm-gate/release/host-architecture": "x86_64\namd64\n",
        }
        if wheels:
            held = {
                service: {
                    "wheel": "aweb-1.27.55-py3-none-any.whl",
                    "container_wheel_sha256": wheels
                    if isinstance(wheels, str)
                    else digest(self.wheel),
                    "installed_version": "1.27.55",
                }
                for service in ("aweb-alpha", "aweb-beta")
            }
            self.evidence[
                f"tmp/aweb-candidate-gate-{self.sha}-20261126T000000Z-1/release-wheels.json"
            ] = json.dumps(held)

    def test_aweb_release_gate_places_the_files_and_is_green_when_every_check_holds(
        self,
    ):
        self.aweb_evidence()
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["exit"], 0)
        self.assertEqual(receipt["project"], "aweb")
        self.assertEqual(receipt["sha"], self.sha)
        self.assertEqual(receipt["intent"], "train")
        self.assertEqual(receipt["command"], "make candidate-gate")
        self.assertEqual(receipt["files"], self.shipped)
        self.assertEqual(receipt["rebuilt_files"], self.shipped)
        self.assertEqual(
            receipt["installed_wheels"]["aweb-alpha"]["container_wheel_sha256"],
            digest(self.wheel),
        )
        self.assertEqual(receipt["host_architecture"], ["x86_64", "amd64"])
        self.assertTrue(
            all(value.startswith("sha256:") for value in receipt["files"].values())
        )
        [call] = self.calls
        self.assertIn(
            "export AWEB_CANDIDATE_RELEASE_FILES=/opt/vm-gate/release-files",
            call["command"],
        )
        self.assertIn("make candidate-gate", call["command"])
        self.assertIn(f'test "$(git rev-parse HEAD)" = {self.sha}', call["command"])
        self.assertIn("uv build --quiet --wheel --sdist", call["command"])
        placed = call["executor_factory"].keywords["files"]
        self.assertEqual(sorted(path.name for path in placed), sorted(self.shipped))
        # The guest's main is S itself, as the release job's aweb suite has it:
        # a full gate refuses a head that is not on the guest's main.
        self.assertEqual(call["source"]["scope"], "branch qualification")
        self.assertEqual(call["source"]["frozen_main"], self.sha)
        self.assertEqual(receipt["source_scope"], "branch qualification")

    def test_aweb_rebuild_beside_a_builders_own_marker_is_green(self):
        self.aweb_evidence(rebuilt={**self.shipped, ".gitignore": digest(b"*\n")})
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["rebuilt_files"], self.shipped)

    def test_aweb_rebuild_missing_a_shipped_file_is_red(self):
        self.aweb_evidence(
            rebuilt={
                "aweb-1.27.55-py3-none-any.whl": self.shipped[
                    "aweb-1.27.55-py3-none-any.whl"
                ]
            }
        )
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 1, receipt)

    def test_aweb_head_that_does_not_contain_main_is_refused_before_boot(self):
        git(self.repo, "checkout", "--quiet", "--detach", self.main)
        aside = commit(self.repo, "aside")
        moved = self.root / "teammate-aweb"
        git(self.root, "clone", "--quiet", str(self.remote), str(moved))
        git(moved, "config", "user.email", "fixture@example.invalid")
        git(moved, "config", "user.name", "Fixture")
        commit(moved, "landed")
        git(moved, "push", "--quiet", "origin", "HEAD:main")
        code, receipt = self.invoke("aweb", "--files", str(self.files), sha=aside)
        self.assertEqual(code, 2, receipt)
        self.assertIn("fast-forward", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_aweb_rebuild_that_differs_from_the_files_is_red(self):
        self.aweb_evidence(
            rebuilt={**self.shipped, "aweb-1.27.55.tar.gz": digest(b"other")}
        )
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 1, receipt)

    def test_aweb_container_holding_another_wheel_is_red(self):
        self.aweb_evidence(wheels=digest(b"another wheel"))
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 1, receipt)

    def test_aweb_green_suite_without_the_wheel_record_is_red(self):
        self.aweb_evidence(wheels=False)
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 1, receipt)
        self.assertIsNone(receipt["installed_wheels"])

    def test_aweb_red_suite_is_red(self):
        self.aweb_evidence(suite="2")
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 1, receipt)
        self.assertEqual(receipt["suite_exit"], 2)

    def test_a_missing_suite_exit_or_a_machine_fault_is_infrastructure(self):
        self.aweb_evidence()
        del self.evidence["var/log/vm-gate/release/aweb/exit"]
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 70, receipt)
        self.assertIsNone(receipt["suite_exit"])
        self.aweb_evidence()
        original = self.runtime

        def faulty(**kwargs):
            runtime = original(**kwargs)
            run = runtime.run
            runtime.run = lambda: {
                **run(),
                "exit": 70,
                "infrastructure": "infrastructure",
                "error": "lost",
            }
            return runtime

        self.runtime = faulty
        code, receipt = self.invoke("aweb", "--files", str(self.files))
        self.assertEqual(code, 70, receipt)
        self.assertEqual(receipt["vm_gate"]["infrastructure"], "infrastructure")

    def test_aweb_refusals_write_a_receipt_and_start_no_machine(self):
        for extra, reason in (
            (("--image", INDEX), "Cloud's inputs"),
            (("--aweb-source", self.sha), "Cloud's inputs"),
            (("--stages", "checks"), "full gate"),
        ):
            with self.subTest(extra=extra):
                code, receipt = self.invoke("aweb", "--files", str(self.files), *extra)
                self.assertEqual(code, 2, receipt)
                self.assertEqual(receipt["vm_gate"]["infrastructure"], "refused")
                self.assertIn(reason, receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_aweb_branch_intent_is_refused(self):
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "aweb",
                "--repo",
                str(self.repo),
                "--sha",
                self.sha,
                "--machine",
                "merak",
                "--receipt",
                str(self.receipt),
            ],
            factory=self.runtime,
            out=io.StringIO(),
        )
        self.assertEqual(code, 2)
        self.assertIn(
            "--intent train", json.loads(self.receipt.read_text())["vm_gate"]["error"]
        )
        self.assertEqual(self.calls, [])

    def test_aweb_on_a_native_machine_is_refused(self):
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "aweb",
                "--repo",
                str(self.repo),
                "--sha",
                self.sha,
                "--intent",
                "train",
                "--machine",
                "antares",
                "--receipt",
                str(self.receipt),
                "--files",
                str(self.files),
            ],
            factory=self.runtime,
            out=io.StringIO(),
        )
        self.assertEqual(code, 2)
        self.assertIn(
            "runs in a guest", json.loads(self.receipt.read_text())["vm_gate"]["error"]
        )
        self.assertEqual(self.calls, [])

    def test_a_project_without_a_receipt_is_refused(self):
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "aweb",
                "--repo",
                str(self.repo),
                "--sha",
                self.sha,
                "--intent",
                "train",
            ],
            factory=self.runtime,
            out=io.StringIO(),
        )
        # With no receipt to write, the refusal takes run's own exit for a refusal.
        self.assertEqual(code, 78)
        self.assertFalse(self.receipt.exists())
        self.assertEqual(self.calls, [])

    # ac

    def resolved(self, image, run_id, out):
        """release.image_archive: the index's amd64 member, saved for the guest."""
        self.assertEqual(image, INDEX)
        out.write_bytes(b"image")
        return {
            "image": image,
            "member": MEMBER_DIGEST,
            "config": "sha256:" + "d" * 64,
            "member_architecture": "amd64",
            "archive_sha256": "0" * 64,
        }

    def cloud_evidence(
        self, *, built=None, inputs=True, suite="0", built_line=True, stages=None
    ):
        built = built or self.sha
        self.evidence = {
            "var/log/vm-gate/release/cloud/exit": suite + "\n",
            # What a real guest writes: uname -m, then the engine's architecture.
            "var/log/vm-gate/release/host-architecture": "x86_64\nx86_64\n",
        }
        verdicts = (
            {stage: "PASSED" for stage in project.release.CLOUD_GATE_STAGES}
            if stages is None
            else stages
        )
        if verdicts:
            self.evidence[f"tmp/ac-candidate-gate-{self.cloud_sha}/summary.tsv"] = (
                "".join(
                    f"{stage}\t{verdict}\t{stage}.log\t1s\n"
                    for stage, verdict in verdicts.items()
                )
            )
        if inputs:
            self.evidence[f"tmp/ac-candidate-gate-{self.cloud_sha}/inputs.tsv"] = (
                f"cloud-sha\t{self.cloud_sha}\naweb-lock-source\t{self.sha}\naweb-lock-tag\tserver-v1.27.55\n"
                + (f"aweb-built-head\t{built}\n" if built_line else "")
            )

    def invoke_release_gate(self, *extra):
        with patch.object(project.release, "image_archive", self.resolved):
            return self.invoke(
                "ac", "--image", INDEX, "--aweb-source", self.sha, *extra
            )

    def test_ac_release_gate_reads_the_built_commit_from_cloud_evidence(self):
        self.cloud_evidence()
        code, receipt = self.invoke_release_gate()
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["project"], "ac")
        self.assertEqual(receipt["command"], "make release-gate")
        self.assertEqual(receipt["aweb_source"], self.sha)
        self.assertEqual(receipt["aweb_source_built"], self.sha)
        self.assertEqual(receipt["aweb_source_tag"], "server-v1.27.55")
        self.assertEqual(
            receipt["image"],
            {
                "index": "sha256:" + "a" * 64,
                "member": MEMBER_DIGEST,
                "config": "sha256:" + "d" * 64,
                "member_architecture": "amd64",
            },
        )
        # Every digest in the receipt is the bare sha256:<hex>, never a reference.
        for field in ("index", "member", "config"):
            self.assertRegex(receipt["image"][field], r"\Asha256:[0-9a-f]{64}\Z")
        [call] = self.calls
        self.assertIn("make release-gate", call["command"])
        # The gate proves the index and its member separately: two digests.
        self.assertIn(f"AC_CANDIDATE_RELEASE_IMAGE={INDEX}", call["command"])
        self.assertIn(
            f"AC_CANDIDATE_RELEASE_IMAGE_MEMBER={MEMBER_DIGEST}", call["command"]
        )
        self.assertIn(f"AC_CANDIDATE_AWEB_LOCK_SOURCE_SHA={self.sha}", call["command"])
        self.assertNotIn("AC_CANDIDATE_AWEB_WHEELS", call["command"])
        self.assertNotIn("make candidate-gate", call["command"])
        inputs = call["executor_factory"].keywords["release"]
        self.assertNotIn("files", inputs)
        self.assertEqual(inputs["hermes_key"], self.key)
        # One suite has the whole machine: no split, no budget passed.
        self.assertNotIn("vm_gate.budget", call["command"])
        self.assertNotIn("GATE_CPUS", call["command"])

    def test_ac_release_gate_is_green_only_when_every_stage_in_its_summary_passed(self):
        every = {stage: "PASSED" for stage in project.release.CLOUD_GATE_STAGES}
        first = project.release.CLOUD_GATE_STAGES[0]
        for name, stages, expected in (
            ("all passed", every, 0),
            ("one failed", {**every, first: "FAILED"}, 1),
            (
                "one row missing",
                {stage: v for stage, v in every.items() if stage != first},
                1,
            ),
            ("no summary", {}, 1),
        ):
            with self.subTest(name=name):
                self.calls.clear()
                self.cloud_evidence(stages=stages)
                code, receipt = self.invoke_release_gate()
                self.assertEqual(code, expected, receipt)
                expected_verdicts = {
                    stage: stages.get(stage, "MISSING") for stage in every
                }
                self.assertEqual(receipt["stages"], expected_verdicts)

    def test_the_ac_receipt_fixture_has_the_form_project_job_writes(self):
        self.cloud_evidence()
        code, receipt = self.invoke_release_gate()
        self.assertEqual(code, 0, receipt)
        fixture = json.loads(AC_RECEIPT_FIXTURE.read_text())
        self.assertEqual(form(receipt), form(fixture))
        self.assertEqual(form(fixture["image"]["index"]), "<digest>")
        self.assertEqual(form(fixture["aweb_source_built"]), "<commit>")

    def test_ac_built_commit_other_than_the_input_is_red(self):
        self.cloud_evidence(built="e" * 40)
        code, receipt = self.invoke_release_gate()
        self.assertEqual(code, 1, receipt)
        self.assertEqual(receipt["aweb_source_built"], "e" * 40)

    def test_ac_green_suite_without_cloud_inputs_is_red_and_copies_nothing(self):
        self.cloud_evidence(inputs=False)
        code, receipt = self.invoke_release_gate()
        self.assertEqual(code, 1, receipt)
        self.assertIsNone(receipt["aweb_source_built"])

    def test_ac_without_the_built_head_line_is_red_and_never_falls_back_to_the_input(
        self,
    ):
        self.cloud_evidence(built_line=False)
        code, receipt = self.invoke_release_gate()
        self.assertEqual(code, 1, receipt)
        self.assertIsNone(receipt["aweb_source_built"])

    def test_ac_files_are_refused(self):
        code, receipt = self.invoke("ac", "--files", str(self.files))
        self.assertEqual(code, 2)
        self.assertIn("aweb's input", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_ac_image_without_aweb_source_is_refused(self):
        code, receipt = self.invoke("ac", "--image", INDEX)
        self.assertEqual(code, 2)
        self.assertIn("--aweb-source", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_ac_image_named_by_tag_is_refused(self):
        code, receipt = self.invoke(
            "ac", "--image", "ghcr.io/awebai/ac:latest", "--aweb-source", self.sha
        )
        self.assertEqual(code, 2)
        self.assertIn("<repository>@sha256:<index>", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_ac_release_on_a_moved_main_is_refused(self):
        moved = self.move_main()
        code, receipt = self.invoke_release_gate()
        self.assertEqual(code, 2)
        self.assertIn("Cloud main moved", receipt["vm_gate"]["error"])
        self.assertIn(moved, receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_ac_train_gate_is_green_only_when_every_stage_passed(self):
        head = self.train_head()
        for verdict, expected in (("PASSED", 0), ("FAILED", 1)):
            with self.subTest(verdict=verdict):
                self.calls.clear()
                self.evidence = {"var/log/vm-gate/release/cloud/exit": "0\n"}
                # A stage run's summary opens with a comment row, which is no stage.
                rows = "# stage run, NOT release evidence: all\n" + "".join(
                    f"{stage}\t{verdict if stage == project.release.CLOUD_GATE_STAGES[0] else 'PASSED'}\t{stage}.log\t1s\n"
                    for stage in project.release.CLOUD_GATE_STAGES
                )
                self.evidence[f"tmp/ac-candidate-gate-{head}-1/summary.tsv"] = rows
                code, receipt = self.invoke("ac", sha=head)
                self.assertEqual(code, expected, receipt)
                self.assertEqual(receipt["command"], "make gate GATE_STAGES=all")
                self.assertNotIn("aweb_source_built", receipt)
                [call] = self.calls
                self.assertIn("make gate GATE_STAGES=all", call["command"])

    # servers

    def servers_spec(
        self,
        *,
        bundle_sha256=None,
        commit_sha=None,
        steps=None,
        registry=True,
        root=None,
        images=None,
        **source,
    ):
        """A reviewed spec over a real servers bundle: one step, as D has it."""
        origin = self.root / "servers-origin"
        if not origin.exists():
            origin.mkdir()
            git(origin, "init", "-b", "main")
            git(origin, "config", "user.email", "fixture@example.invalid")
            git(origin, "config", "user.name", "Fixture")
            self.servers_sha = commit(origin, "journey")
            self.servers_bundle = self.root / "servers.bundle"
            git(origin, "bundle", "create", str(self.servers_bundle), "main")
        spec = {
            "sources": {
                "servers": {
                    "bundle": str(self.servers_bundle),
                    "bundle_sha256": bundle_sha256
                    or digest(self.servers_bundle.read_bytes()),
                    "ref": "refs/heads/main",
                    "commit": commit_sha or self.servers_sha,
                    **source,
                }
            },
            "steps": steps
            if steps is not None
            else [
                {
                    "name": "d",
                    "user": "gateuser",
                    "cwd": "servers",
                    "expect_exit": 0,
                    "command": "PYTHONUNBUFFERED=1 journey/rehearse.sh --core localhost:5000 {run_dir} --external-postgres",
                    "require": ["^DOWN: nothing of the project is left"],
                    "forbid": ["^DOWN FAILED"],
                }
            ],
        }
        if root is not None:
            spec["root"] = root
        if images is not None:
            spec["images"] = images
        if registry:
            spec["registry"] = {
                "name": "registry",
                "port": 5000,
                "image": "docker.io/library/registry@sha256:" + "a" * 64,
            }
        path = self.root / f"spec-{len(list(self.root.glob('spec-*.json')))}.json"
        path.write_text(json.dumps(spec))
        self.spec_digest = digest(path.read_bytes())
        return path

    def servers_evidence(
        self,
        *,
        verdict="passed",
        removed=True,
        guest_commit=None,
        exit_code="0",
        spec_sha256=None,
        error=None,
        collector_error=None,
    ):
        result = {
            "sources": {
                "servers": {
                    "shipped_bundle_sha256": digest(self.servers_bundle.read_bytes()),
                    "guest_commit": guest_commit or self.servers_sha,
                    "error": None,
                }
            },
            "registry": {
                "image": "docker.io/library/registry@sha256:" + "a" * 64,
                "started": True,
                "removed": removed,
                "error": None,
            },
            "steps": [
                {
                    "name": "d",
                    "uid": 1000,
                    "exit": 0,
                    "verdict": verdict,
                    "reason": None,
                    "collector_error": collector_error,
                }
            ],
            "versions": {"docker": "29.9.3", "compose": "2.40.0"},
            "error": error,
            "spec_sha256": spec_sha256 or self.spec_digest,
        }
        self.evidence = {
            "var/log/vm-gate/servers/result.json": json.dumps(result),
            "var/log/vm-gate/servers/exit": exit_code + "\n",
        }

    def invoke_servers(self, spec, *extra, repo=None, sha=None):
        return self.invoke(
            "servers",
            "--steps",
            str(spec),
            *extra,
            repo=repo or self.servers_bundle,
            sha=sha or self.servers_sha,
        )

    def test_servers_ships_the_spec_and_its_bundles_and_records_every_source(self):
        spec = self.servers_spec()
        self.servers_evidence()
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 0, receipt)
        [call] = self.calls
        self.assertIn(
            "vm_gate/servers_run.py /opt/vm-gate/servers-spec.json /var/log/vm-gate/servers",
            call["command"],
        )
        self.assertEqual(receipt["spec_sha256"], digest(spec.read_bytes()))
        bundle = digest(self.servers_bundle.read_bytes())
        self.assertEqual(
            receipt["sources"]["servers"],
            {
                "ref": "refs/heads/main",
                "commit": self.servers_sha,
                "author_bundle_sha256": bundle,
                "shipped_bundle_sha256": bundle,
                "guest_commit": self.servers_sha,
                "error": None,
            },
        )
        self.assertEqual(receipt["result"]["steps"][0]["uid"], 1000)
        servers = call["executor_factory"].keywords["servers"]
        # The guest gets the reviewed bytes and checks their digest itself.
        self.assertEqual(servers["spec_bytes"], spec.read_bytes())
        self.assertIn(f"--spec-sha256 {digest(spec.read_bytes())} ", call["command"])

    def registry_image(self, **changes):
        """The qualified export of a completed run in the operator's own, canonical state_root."""
        state_root = (self.root / "state").resolve()
        config = json.loads(self.config.read_text())
        config["state_root"] = str(state_root)
        self.config.write_text(json.dumps(config))
        self.qualified = QualifyingRun(state_root, self.root / "receipts/b7.json")
        return self.qualified.entry(**changes)

    def test_servers_images_are_staged_shipped_recorded_and_their_copies_removed(self):
        spec = self.servers_spec(images={"registry": self.registry_image()})
        self.servers_evidence()
        seen = []
        runtime = self.runtime

        def staged_runtime(**kwargs):
            staged = kwargs["executor_factory"].keywords["servers"]["images"][
                "registry"
            ]["staged"]
            seen.append(Path(staged).read_bytes())
            (kwargs["directory"] / "image-registry.stdout").write_text(
                json.dumps(
                    {"name": "registry", "id": "sha256:" + "9" * 64, "error": None}
                )
            )
            return runtime(**kwargs)

        self.runtime = staged_runtime
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 0, receipt)
        archive = self.qualified.archive
        self.assertEqual(seen, [archive.read_bytes()])
        registry = receipt["images"]["registry"]
        self.assertEqual(registry["archive_sha256"], digest(archive.read_bytes()))
        self.assertEqual(registry["graph"]["descriptors"], 3)
        self.assertEqual(registry["guest"]["id"], "sha256:" + "9" * 64)
        directory = Path(receipt["evidence"]).parent
        self.assertFalse((directory / "images").exists())
        self.assertTrue(archive.exists())

    def test_a_servers_run_that_fails_before_its_machine_still_removes_the_copies(self):
        spec = self.servers_spec(images={"registry": self.registry_image()})

        def failing_runtime(**kwargs):
            self.calls.append(kwargs)
            raise Infrastructure("no machine")

        self.runtime = failing_runtime
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(
            receipt["vm_gate"]["infrastructure"], "infrastructure", receipt
        )
        directory = self.root / "state/runs" / receipt["run_id"]
        self.assertTrue(directory.exists())
        self.assertFalse((directory / "images").exists())
        self.assertTrue(self.qualified.archive.exists())

    def test_servers_without_images_records_none(self):
        spec = self.servers_spec()
        self.servers_evidence()
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["images"], {})

    def test_a_servers_image_that_is_not_its_graph_starts_no_machine(self):
        spec = self.servers_spec(
            images={"registry": self.registry_image(config="sha256:" + "3" * 64)}
        )
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 2, receipt)
        self.assertEqual(receipt["vm_gate"]["infrastructure"], "refused")
        self.assertIn("config is", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])
        runs = list((self.root / "state/runs").iterdir())
        self.assertTrue(all(not (run / "images").exists() for run in runs))

    def test_servers_is_red_unless_every_step_passed_and_the_registry_is_gone(self):
        spec = self.servers_spec()
        for evidence in (
            {"verdict": "failed", "exit_code": "1"},
            {"removed": False, "exit_code": "1"},
            {"guest_commit": "0" * 40, "exit_code": "1"},
            {"verdict": "unrun", "exit_code": "0"},
        ):
            with self.subTest(evidence=evidence):
                self.servers_evidence(**evidence)
                code, receipt = self.invoke_servers(spec)
                self.assertEqual(code, 1, receipt)

    def test_servers_without_the_runners_record_is_infrastructure(self):
        spec = self.servers_spec()
        self.evidence = {}
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 70, receipt)
        self.assertIsNone(receipt["result"])
        # The runner's own exit is 1 for each of these; the controller makes them infrastructure.
        for evidence, reason in (
            (
                {"spec_sha256": "sha256:" + "0" * 64, "exit_code": "1"},
                "not the admitted",
            ),
            ({"error": "KeyError: 'user'", "exit_code": "1"}, "the runner failed"),
            (
                {
                    "collector_error": "OSError: disk full",
                    "verdict": "failed",
                    "exit_code": "1",
                },
                "evidence collection failed for d",
            ),
        ):
            with self.subTest(reason=reason):
                self.servers_evidence(**evidence)
                code, receipt = self.invoke_servers(spec)
                self.assertEqual(code, 70, receipt)
                self.assertIn(reason, receipt["result_error"])

    def test_servers_genuine_failure_is_red_and_success_green_beside_the_faults(self):
        spec = self.servers_spec()
        for evidence, expected in (
            ({"verdict": "failed", "exit_code": "1"}, 1),
            ({}, 0),
        ):
            with self.subTest(evidence=evidence):
                self.servers_evidence(**evidence)
                code, receipt = self.invoke_servers(spec)
                self.assertEqual(code, expected, receipt)
                self.assertIsNone(receipt["result_error"])

    def test_servers_refusals_write_a_receipt_and_start_no_machine(self):
        root_step = [
            {
                "name": "a",
                "user": "root",
                "cwd": "servers",
                "command": "true",
                "expect_exit": 0,
            }
        ]
        cases = (
            (
                self.servers_spec(bundle_sha256="sha256:" + "0" * 64),
                (),
                "not its author's",
            ),
            (self.servers_spec(commit_sha="1" * 40), (), "in the bundle is"),
            (
                self.servers_spec(registry=True, steps=root_step),
                (),
                "only in a spec marked",
            ),
            (
                self.servers_spec(
                    steps=[
                        {
                            "name": "d",
                            "user": "gateuser",
                            "cwd": "servers",
                            "command": "if then",
                            "expect_exit": 0,
                        }
                    ]
                ),
                (),
                "syntax refused",
            ),
            (
                self.servers_spec(
                    steps=[
                        {
                            "name": "d",
                            "user": "gateuser",
                            "cwd": "naapp",
                            "command": "true",
                            "expect_exit": 0,
                        }
                    ]
                ),
                (),
                "not a source",
            ),
            (
                self.servers_spec(
                    steps=[
                        {
                            "name": "c",
                            "user": "gateuser",
                            "cwd": "servers",
                            "command": "true",
                            "expect_exit": 0,
                            "needs": ["b"],
                        }
                    ]
                ),
                (),
                "not an earlier step",
            ),
            (
                self.servers_spec(
                    steps=[
                        {
                            "name": "d",
                            "user": "gateuser",
                            "cwd": "servers",
                            "command": "true",
                            "expect_exit": 0,
                            "artifacts": ["{run_dir}/../world.env"],
                        }
                    ]
                ),
                (),
                "inside",
            ),
            (self.servers_spec(), ("--files", str(self.files)), "not servers'"),
        )
        for spec, extra, reason in cases:
            with self.subTest(reason=reason):
                code, receipt = self.invoke_servers(spec, *extra)
                self.assertEqual(code, 2, receipt)
                self.assertIn(reason, receipt["vm_gate"]["error"])
        spec = self.servers_spec()
        code, receipt = self.invoke_servers(spec, sha=self.sha)
        self.assertIn(
            "--repo and --sha are the spec's servers bundle",
            receipt["vm_gate"]["error"],
        )
        code, receipt = self.invoke(
            "servers", repo=self.servers_bundle, sha=self.servers_sha
        )
        self.assertIn("needs --steps", receipt["vm_gate"]["error"])
        code, receipt = self.invoke("aweb", "--steps", str(spec))
        self.assertIn(
            "--steps is the servers project's input", receipt["vm_gate"]["error"]
        )
        self.assertEqual(self.calls, [])

    # servers: root steps, only in an operator-approved spec

    def approve_root_specs(self, *digests):
        config = json.loads(self.config.read_text())
        config["servers_root_specs"] = list(digests)
        self.config.write_text(json.dumps(config))

    def root_steps(self, command="team/install-docker.sh"):
        return [
            {
                "name": "ruleset",
                "user": "root",
                "cwd": "servers",
                "command": command,
                "expect_exit": 0,
            }
        ]

    def test_an_approved_root_spec_runs_its_runner_as_root(self):
        spec = self.servers_spec(steps=self.root_steps(), root=True, registry=False)
        self.approve_root_specs(digest(spec.read_bytes()))
        self.servers_evidence()
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 0, receipt)
        self.assertIs(receipt["root"], True)
        [call] = self.calls
        self.assertIn("--users root=0", call["command"])
        self.assertIs(call["executor_factory"].keywords["servers"]["root"], True)

    def test_a_gateuser_spec_expects_uid_1000(self):
        spec = self.servers_spec()
        self.servers_evidence()
        code, receipt = self.invoke_servers(spec)
        self.assertEqual(code, 0, receipt)
        self.assertIs(receipt["root"], False)
        [call] = self.calls
        self.assertIn("--users gateuser=1000", call["command"])
        self.assertIs(call["executor_factory"].keywords["servers"]["root"], False)

    def test_a_root_spec_is_refused_unless_the_operator_approved_those_exact_bytes(
        self,
    ):
        approved = self.servers_spec(steps=self.root_steps(), root=True, registry=False)
        self.approve_root_specs(digest(approved.read_bytes()))
        cases = (
            (
                self.servers_spec(
                    steps=self.root_steps("team/install-docker.sh --other"),
                    root=True,
                    registry=False,
                ),
                "not one the operator approved",
            ),
            (
                self.servers_spec(
                    steps=self.root_steps()
                    + [
                        {
                            "name": "after",
                            "user": "gateuser",
                            "cwd": "servers",
                            "command": "true",
                            "expect_exit": 0,
                        }
                    ],
                    root=True,
                    registry=False,
                ),
                "every step of a root spec runs as root",
            ),
            (
                self.servers_spec(steps=self.root_steps(), root="yes", registry=False),
                "root is true or false",
            ),
        )
        for spec, reason in cases:
            with self.subTest(reason=reason):
                code, receipt = self.invoke_servers(spec)
                self.assertEqual(code, 2, receipt)
                self.assertIn(reason, receipt["vm_gate"]["error"])
        self.approve_root_specs()
        code, receipt = self.invoke_servers(approved)
        self.assertEqual(code, 2, receipt)
        self.assertIn("not one the operator approved", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_a_root_runner_asserts_uid_0_and_skips_runuser_while_a_gateuser_one_keeps_both(
        self,
    ):
        def executor(root):
            return project.servers.ServersExecutor(
                {"compose_project": None},
                self.root,
                {"sha": "0" * 40},
                "true",
                None,
                servers={"root": root, "spec_bytes": b"{}", "bundles": {}},
            )

        rooted, plain = executor(True), executor(False)
        self.assertIn('test "$(id -u)" = 0', rooted.launch_program())
        self.assertNotIn("host_contract", rooted.launch_program())
        self.assertNotIn("runuser", rooted.runner_prefix())
        self.assertIn('test "$(id -u)" = 1000', plain.launch_program())
        self.assertIn("host_contract", plain.launch_program())
        self.assertIn("runuser -u gateuser --", plain.runner_prefix())

    # aweb-cloud: the pilot, Cloud-shaped with its own targets, names and stages

    def pilot_evidence(self, *, stages=None, suite="0", sha=None):
        sha = sha or self.cloud_sha
        rows = {stage: "PASSED" for stage in PILOT_STAGES} if stages is None else stages
        self.evidence = {
            "var/log/vm-gate/release/cloud/exit": suite + "\n",
            "var/log/vm-gate/release/host-architecture": "x86_64\nx86_64\n",
        }
        if rows:
            self.evidence[f"tmp/aweb-cloud-gate-{sha}/summary.tsv"] = "".join(
                f"{stage}\t{verdict}\t{stage}.log\t1\n"
                for stage, verdict in rows.items()
            )
        self.evidence[f"tmp/aweb-cloud-gate-{sha}/inputs.tsv"] = (
            f"source_sha\t{sha}\nscope\trelease\n"
        )

    def pilot_resolved(self, image, run_id, out):
        self.assertEqual(image, PILOT_INDEX)
        out.write_bytes(b"image")
        return {
            "image": image,
            "member": MEMBER_DIGEST,
            "config": "sha256:" + "d" * 64,
            "member_architecture": "amd64",
            "archive_sha256": "0" * 64,
        }

    def without_hermes_key(self):
        config = json.loads(self.config.read_text())
        del config["hermes_key_file"]
        self.config.write_text(json.dumps(config))

    def invoke_pilot_release(self, *extra):
        with patch.object(project.release, "image_archive", self.pilot_resolved):
            return self.invoke("aweb-cloud", "--image", PILOT_INDEX, *extra)

    def test_aweb_cloud_release_gate_takes_the_image_from_its_export(self):
        self.without_hermes_key()
        self.pilot_evidence()
        seen = []

        def exported(image, export, revision, run_id, out):
            seen.append((export, revision))
            return self.pilot_resolved(image, run_id, out)

        def pulled(*args):
            raise AssertionError("the image is read from its export, not a registry")

        with (
            patch.object(project.release, "exported_image_archive", exported),
            patch.object(project.release, "image_archive", pulled),
        ):
            code, receipt = self.invoke(
                "aweb-cloud", "--image", PILOT_INDEX, "--image-archive", "/export.tar"
            )
        self.assertEqual(code, 0, receipt)
        self.assertEqual(seen, [("/export.tar", receipt["sha"])])
        [call] = self.calls
        self.assertIn(f"RELEASE_IMAGE={PILOT_INDEX}", call["command"])
        self.assertIn(f"RELEASE_IMAGE_MEMBER={MEMBER_DIGEST}", call["command"])

    def test_an_image_export_without_its_image_is_refused(self):
        code, receipt = self.invoke("aweb-cloud", "--image-archive", "/export.tar")
        self.assertEqual(code, 2)
        self.assertIn("--image-archive", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_aweb_cloud_release_gate_runs_the_pilots_target_with_its_own_image_names(
        self,
    ):
        self.without_hermes_key()
        self.pilot_evidence()
        code, receipt = self.invoke_pilot_release()
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["project"], "aweb-cloud")
        self.assertEqual(
            receipt["command"], "python3 scripts/gate.py --require-release"
        )
        self.assertIsNone(receipt["aweb_source"])
        self.assertNotIn("aweb_source_built", receipt)
        self.assertEqual(receipt["stages"], {stage: "PASSED" for stage in PILOT_STAGES})
        self.assertEqual(
            receipt["real_main"], {"aweb-cloud": receipt["real_main"]["aweb-cloud"]}
        )
        [call] = self.calls
        self.assertIn("python3 scripts/gate.py --require-release >", call["command"])
        self.assertIn(f"RELEASE_IMAGE={PILOT_INDEX}", call["command"])
        self.assertIn(
            "RELEASE_IMAGE_ARCHIVE=/opt/vm-gate/cloud-image.tar", call["command"]
        )
        self.assertIn(f"RELEASE_IMAGE_MEMBER={MEMBER_DIGEST}", call["command"])
        for absent in ("AC_CANDIDATE_", "HERMES", "GATE_STAGES"):
            self.assertNotIn(absent, call["command"])
        self.assertIsNone(call["executor_factory"].keywords["release"]["hermes_key"])

    def test_aweb_cloud_train_gate_runs_every_stage(self):
        self.without_hermes_key()
        self.pilot_evidence()
        code, receipt = self.invoke("aweb-cloud")
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["command"], "python3 scripts/gate.py")
        [call] = self.calls
        self.assertRegex(call["command"], r"\npython3 scripts/gate.py >")
        self.assertNotIn("GATE_STAGES", call["command"])

    def test_aweb_cloud_is_green_only_when_every_row_passed_and_the_four_are_present(
        self,
    ):
        self.without_hermes_key()
        every = {stage: "PASSED" for stage in PILOT_STAGES}
        for name, stages, expected, recorded in (
            ("the four passed", every, 0, every),
            (
                "a new stage passed too",
                {**every, "decisions": "PASSED"},
                0,
                {**every, "decisions": "PASSED"},
            ),
            (
                "a new stage failed",
                {**every, "decisions": "FAILED"},
                1,
                {**every, "decisions": "FAILED"},
            ),
            (
                "one of the four failed",
                {**every, "storage": "FAILED"},
                1,
                {**every, "storage": "FAILED"},
            ),
            (
                "one of the four missing",
                {k: v for k, v in every.items() if k != "checks"},
                1,
                {
                    **{k: v for k, v in every.items() if k != "checks"},
                    "checks": "MISSING",
                },
            ),
            ("no summary", {}, 1, {stage: "MISSING" for stage in PILOT_STAGES}),
        ):
            with self.subTest(name=name):
                self.calls.clear()
                self.pilot_evidence(stages=stages)
                code, receipt = self.invoke_pilot_release()
                self.assertEqual(code, expected, receipt)
                self.assertEqual(receipt["stages"], recorded)

    def test_each_cloud_project_refuses_the_others_image(self):
        self.without_hermes_key()
        code, receipt = self.invoke("aweb-cloud", "--image", INDEX)
        self.assertEqual(code, 2, receipt)
        self.assertIn("ghcr.io/awebai/awebai-org", receipt["vm_gate"]["error"])
        code, receipt = self.invoke("aweb-cloud", "--image", OLD_PILOT_INDEX)
        self.assertEqual(code, 2, receipt)
        self.assertIn("ghcr.io/awebai/awebai-org", receipt["vm_gate"]["error"])
        code, receipt = self.invoke(
            "ac", "--image", PILOT_INDEX, "--aweb-source", self.sha
        )
        self.assertEqual(code, 2, receipt)
        self.assertIn("ghcr.io/awebai/ac", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_ac_still_needs_the_hermes_key_and_aweb_cloud_does_not(self):
        self.without_hermes_key()
        code, receipt = self.invoke("ac")
        self.assertEqual(code, 2, receipt)
        self.assertIn("hermes_key_file", receipt["vm_gate"]["error"])
        self.pilot_evidence()
        code, receipt = self.invoke("aweb-cloud")
        self.assertEqual(code, 0, receipt)

    def test_aweb_cloud_files_are_refused_and_a_release_needs_no_aweb_source(self):
        self.without_hermes_key()
        code, receipt = self.invoke("aweb-cloud", "--files", str(self.files))
        self.assertEqual(code, 2, receipt)
        self.assertIn("--files", receipt["vm_gate"]["error"])
        self.pilot_evidence()
        code, receipt = self.invoke_pilot_release()
        self.assertEqual(code, 0, receipt)
        self.assertIsNone(receipt["aweb_source"])

    def test_aweb_cloud_on_a_native_machine_is_refused(self):
        self.without_hermes_key()
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "aweb-cloud",
                "--repo",
                str(self.cloud),
                "--sha",
                self.cloud_sha,
                "--intent",
                "train",
                "--machine",
                "antares",
                "--receipt",
                str(self.receipt),
            ],
            factory=self.runtime,
            out=io.StringIO(),
        )
        self.assertEqual(code, 2)
        self.assertIn(
            "runs in a guest", json.loads(self.receipt.read_text())["vm_gate"]["error"]
        )

    def test_the_aweb_cloud_receipt_fixture_has_the_form_project_job_writes(self):
        self.without_hermes_key()
        self.pilot_evidence()
        code, receipt = self.invoke_pilot_release()
        self.assertEqual(code, 0, receipt)
        fixture = json.loads(AWEB_CLOUD_RECEIPT_FIXTURE.read_text())
        self.assertEqual(form(receipt), form(fixture))
        self.assertEqual(fixture["project"], "aweb-cloud")

    def pilot_summary(self, text, *, directory=None):
        """The pilot's summary.tsv exactly as its gate writes it, raw."""
        self.pilot_evidence(stages={})
        self.evidence[
            f"tmp/{directory or 'aweb-cloud-gate-' + self.cloud_sha}/summary.tsv"
        ] = text

    def test_aweb_cloud_judges_its_one_raw_summary(self):
        self.without_hermes_key()
        three = "".join(
            f"{stage}\tPASSED\t{stage}.log\t1\n" for stage in PILOT_STAGES[:3]
        )
        four = "".join(f"{stage}\tPASSED\t{stage}.log\t1\n" for stage in PILOT_STAGES)
        for name, text, expected in (
            ("the four", four, 0),
            (
                "a further stage passed",
                four + "decisions\tPASSED\tdecisions.log\t3\n",
                0,
            ),
            (
                "a further stage not run",
                four + "decisions\tNOT RUN\tdecisions.log\t0\n",
                1,
            ),
            (
                "a stage failed, then passed",
                "checks\tFAILED\tchecks.log\t1\n" + four,
                1,
            ),
            ("a stage twice, both passed", four + "image\tPASSED\timage.log\t1\n", 1),
            ("a malformed row", four + "garbage\n", 1),
            ("an empty stage name", four + "\tPASSED\tx.log\t1\n", 1),
            ("the last row truncated to two fields", three + "image\tPASSED", 1),
            ("a row without its log", three + "image\tPASSED\t\t1\n", 1),
            ("a row without its seconds", three + "image\tPASSED\timage.log\n", 1),
            ("negative seconds", three + "image\tPASSED\timage.log\t-1\n", 1),
            (
                "seconds that are no number",
                three + "image\tPASSED\timage.log\tsoon\n",
                1,
            ),
            ("a fifth field", three + "image\tPASSED\timage.log\t1\textra\n", 1),
            ("zero seconds", three + "image\tPASSED\timage.log\t0\n", 0),
        ):
            with self.subTest(name=name):
                self.calls.clear()
                self.pilot_summary(text)
                code, receipt = self.invoke_pilot_release()
                self.assertEqual(code, expected, (name, receipt["stages"]))

    def test_aweb_cloud_reads_only_its_exact_directory(self):
        self.without_hermes_key()
        half = lambda stages: "".join(
            f"{stage}\tPASSED\t{stage}.log\t1\n" for stage in stages
        )
        self.pilot_summary(half(PILOT_STAGES[:2]))
        # A second directory whose rows would complete the four must not count.
        self.evidence[f"tmp/aweb-cloud-gate-{self.cloud_sha}-other/summary.tsv"] = half(
            PILOT_STAGES[2:]
        )
        code, receipt = self.invoke_pilot_release()
        self.assertEqual(code, 1, receipt)
        self.assertEqual(receipt["stages"]["storage"], "MISSING")

    def test_aweb_cloud_keeps_the_pilots_own_exit(self):
        self.without_hermes_key()
        for suite, expected, classification in (
            ("0", 0, None),
            ("1", 1, None),
            ("2", 2, "refused"),
            ("70", 70, "infrastructure"),
        ):
            with self.subTest(suite=suite):
                self.calls.clear()
                self.pilot_evidence(suite=suite)
                code, receipt = self.invoke_pilot_release()
                self.assertEqual(code, expected, receipt)
                self.assertEqual(receipt["suite_exit"], int(suite))
                self.assertEqual(receipt["suite_classification"], classification)
        # The guest runs the pilot's gate itself, so make cannot fold its exit into 2.
        [call] = self.calls
        self.assertIn("python3 scripts/gate.py --require-release", call["command"])
        self.assertNotIn("make release-gate", call["command"])

    def test_an_aweb_source_pin_nothing_can_attest_is_refused_before_boot(self):
        self.without_hermes_key()
        code, receipt = self.invoke_pilot_release("--aweb-source", self.sha)
        self.assertEqual(code, 2, receipt)
        self.assertIn("builds no aweb", receipt["vm_gate"]["error"])
        code, receipt = self.invoke("aweb-cloud", "--aweb-source", self.sha)
        self.assertEqual(code, 2, receipt)
        self.assertEqual(self.calls, [])

    # aweb-cloud with its journeys stage: its gate pins the mail sink's commit and
    # bytes, and the launcher ships that checkout beside Cloud's as its own source.

    def sink_repository(self, text=b"the journeys' mail sink\n"):
        """awebai/ac as the operator holds it: one commit with the mail sink."""
        sink = self.root / "ac"
        git(self.root, "init", "--quiet", "-b", "main", str(sink))
        git(sink, "config", "user.email", "fixture@example.invalid")
        git(sink, "config", "user.name", "Fixture")
        (sink / "scripts").mkdir()
        (sink / "scripts/journey_mail_sink.py").write_bytes(text)
        git(sink, "add", "scripts/journey_mail_sink.py")
        git(sink, "commit", "--quiet", "-m", "sink")
        return sink, git(sink, "rev-parse", "HEAD"), hashlib.sha256(text).hexdigest()

    def journeys_head(self, gate):
        """A train head whose scripts/gate.py is ``gate``."""
        (self.cloud / "scripts/gate.py").write_text(gate)
        git(self.cloud, "add", "scripts/gate.py")
        git(self.cloud, "commit", "--quiet", "-m", "journeys")
        return git(self.cloud, "rev-parse", "HEAD")

    def journeys_evidence(self, head, journeys="PASSED"):
        stages = {stage: "PASSED" for stage in PILOT_STAGES}
        if journeys is not None:
            stages["journeys"] = journeys
        self.pilot_evidence(stages=stages, sha=head)

    def test_a_journeys_head_ships_its_pinned_sink_and_is_green_with_journeys_passed(
        self,
    ):
        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        head = self.journeys_head(journey_gate(sink_commit, sink_sha256))
        self.journeys_evidence(head)
        shipped = {}

        def runtime(**kwargs):
            # The sink's bundle exists when the machine starts, and it is the receipt's.
            bundle = kwargs["executor_factory"].keywords["release"]["sink"]
            shipped["sha256"] = digest(bundle.read_bytes())
            return self.runtime(**kwargs)

        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "aweb-cloud",
                "--repo",
                str(self.cloud),
                "--sha",
                head,
                "--intent",
                "train",
                "--machine",
                "merak",
                "--receipt",
                str(self.receipt),
                "--sink-repo",
                str(sink),
            ],
            factory=runtime,
            out=io.StringIO(),
        )
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual(code, 0, receipt)
        self.assertEqual(
            receipt["journeys"],
            {
                "repository": str(sink.resolve()),
                "file": "scripts/journey_mail_sink.py",
                "commit": sink_commit,
                "file_sha256": "sha256:" + sink_sha256,
                "bundle_sha256": shipped["sha256"],
            },
        )
        self.assertEqual(receipt["stages"]["journeys"], "PASSED")
        [call] = self.calls
        command = call["command"]
        bundle_hex = shipped["sha256"].removeprefix("sha256:")
        self.assertIn(f"{bundle_hex}  /opt/vm-gate/sink.bundle", command)
        self.assertIn(f"checkout --quiet --detach {sink_commit}", command)
        self.assertIn(
            f"{sink_sha256}  /home/gateuser/sink-source/scripts/journey_mail_sink.py",
            command,
        )
        self.assertIn("JOURNEY_SINK_CHECKOUT=/home/gateuser/sink-source", command)
        # The sink is checked before Cloud's gate starts.
        self.assertLess(
            command.index("sink-source/scripts/journey_mail_sink.py"),
            command.index("python3 scripts/gate.py"),
        )

    def test_a_journeys_head_is_red_unless_its_journeys_row_passed(self):
        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        head = self.journeys_head(journey_gate(sink_commit, sink_sha256))
        for journeys, expected in (
            ("PASSED", 0),
            ("FAILED", 1),
            ("NOT RUN", 1),
            (None, 1),
        ):
            with self.subTest(journeys=journeys):
                self.calls.clear()
                self.journeys_evidence(head, journeys)
                code, receipt = self.invoke(
                    "aweb-cloud", "--sink-repo", str(sink), sha=head
                )
                self.assertEqual(code, expected, receipt)
                self.assertEqual(receipt["stages"]["journeys"], journeys or "MISSING")

    def test_a_journeys_head_without_its_sink_starts_no_machine(self):
        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        for name, gate, extra, says in (
            (
                "no --sink-repo",
                journey_gate(sink_commit, sink_sha256),
                (),
                "--sink-repo",
            ),
            (
                "the sink's bytes are not the pinned ones",
                journey_gate(sink_commit, "0" * 64),
                ("--sink-repo", str(sink)),
                "sha256",
            ),
            (
                "the pinned commit is not in the sink repository",
                journey_gate("1" * 40, sink_sha256),
                ("--sink-repo", str(sink)),
                "1" * 40,
            ),
            (
                "the pinned file is not in the commit",
                journey_gate(sink_commit, sink_sha256, file="scripts/elsewhere.py"),
                ("--sink-repo", str(sink)),
                "scripts/elsewhere.py",
            ),
            (
                "journeys without its pins",
                'STAGES = ("checks", "storage", "image", "journeys")\n',
                ("--sink-repo", str(sink)),
                "SINK_",
            ),
        ):
            with self.subTest(name=name):
                head = self.journeys_head(gate)
                code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
                self.assertEqual(code, 2, receipt)
                self.assertIn(says, receipt["vm_gate"]["error"])
                self.assertEqual(self.calls, [])

    def test_a_stages_declaration_the_launcher_cannot_decode_starts_no_machine(self):
        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        pins = journey_gate(sink_commit, sink_sha256).split("\n", 1)[1]
        for name, gate in (
            ("computed stages", "STAGES = (computed_stages)\n" + pins),
            ("a name, not a tuple", "STAGES = computed_stages\n" + pins),
            ("a stage that is not a string", 'STAGES = ("checks", 3)\n' + pins),
            (
                "stages assigned twice",
                'STAGES = ("checks", "storage", "image")\n'
                'STAGES = ("checks", "storage", "image", "journeys")\n' + pins,
            ),
            (
                "a second write through a tuple target",
                'STAGES = ("checks", "storage", "image")\n'
                '(STAGES,) = (("checks", "storage", "image", "journeys"),)\n' + pins,
            ),
            (
                "a second write through a starred target",
                'STAGES = ("checks", "storage", "image")\n'
                'first, *STAGES = ("x", "checks", "journeys")\n' + pins,
            ),
            (
                "a second write in a loop",
                'STAGES = ("checks", "storage", "image")\n'
                'for STAGES in [("checks", "journeys")]:\n    pass\n' + pins,
            ),
            (
                "a second binding by import",
                'STAGES = ("checks", "storage", "image")\n'
                "from elsewhere import STAGES\n" + pins,
            ),
            ("no STAGES", pins),
            ("source that does not parse", 'STAGES = ("checks",\n'),
        ):
            head = self.journeys_head(gate)
            for extra in ((), ("--sink-repo", str(sink))):
                with self.subTest(name=name, sink=bool(extra)):
                    self.calls.clear()
                    code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
                    self.assertEqual(code, 2, receipt)
                    self.assertIn("STAGES", receipt["vm_gate"]["error"])
                    self.assertEqual(self.calls, [])

    def test_a_single_quoted_journeys_declaration_still_requires_journeys(self):
        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        gate = (
            "STAGES = ('checks', 'storage', 'image', 'journeys')\n"
            f"SINK_FILE = 'scripts/journey_mail_sink.py'\n"
            f"SINK_COMMIT = '{sink_commit}'\n"
            f"SINK_SHA256 = '{sink_sha256}'\n"
        )
        head = self.journeys_head(gate)
        code, receipt = self.invoke("aweb-cloud", sha=head)
        self.assertEqual(code, 2, receipt)
        self.assertIn("--sink-repo", receipt["vm_gate"]["error"])
        self.journeys_evidence(head, journeys=None)
        code, receipt = self.invoke("aweb-cloud", "--sink-repo", str(sink), sha=head)
        self.assertEqual(code, 1, receipt)
        self.assertEqual(receipt["stages"]["journeys"], "MISSING")
        self.assertEqual(receipt["journeys"]["commit"], sink_commit)

    def test_a_pre_journey_head_keeps_the_four_stage_contract_and_takes_no_sink(self):
        self.without_hermes_key()
        sink, _, _ = self.sink_repository()
        self.pilot_evidence()
        code, receipt = self.invoke("aweb-cloud")
        self.assertEqual(code, 0, receipt)
        self.assertIsNone(receipt["journeys"])
        self.assertEqual(receipt["stages"], {stage: "PASSED" for stage in PILOT_STAGES})
        [call] = self.calls
        self.assertNotIn("JOURNEY_SINK_CHECKOUT", call["command"])
        self.assertNotIn("sink.bundle", call["command"])
        self.assertIsNone(call["executor_factory"].keywords["release"]["sink"])
        self.calls.clear()
        code, receipt = self.invoke("aweb-cloud", "--sink-repo", str(sink))
        self.assertEqual(code, 2, receipt)
        self.assertIn("no journeys stage", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_only_aweb_cloud_takes_a_sink_repository(self):
        sink, _, _ = self.sink_repository()
        code, receipt = self.invoke("ac", "--sink-repo", str(sink))
        self.assertEqual(code, 2, receipt)
        self.assertIn("--sink-repo", receipt["vm_gate"]["error"])
        code, receipt = self.invoke("aweb", "--sink-repo", str(sink))
        self.assertEqual(code, 2, receipt)
        self.assertIn("--sink-repo", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    # aweb-cloud with an installed client pair: the head names the row it writes for
    # it, the operator pins the pair's receipt, and the guest gets the pair read-only
    # beside a private directory the run's evidence never holds.

    def pair_head(self, sink_commit, sink_sha256, row="hosted_accept"):
        line = f'INSTALLED_PAIR_ROW = "{row}"\n' if row else ""
        return self.journeys_head(journey_gate(sink_commit, sink_sha256) + line)

    def real_pair(self, name="pair", **changes):
        """A pair whose receipt names a framework commit the operator's aweb repository holds."""
        from test_installed_pair import BUNDLE, framework_commit, write_pair

        commit, tree = framework_commit(self.repo)
        directory = self.root / name
        pinned = write_pair(
            directory,
            framework={
                "source_revision": commit,
                "source_tree": tree,
                "bundle_sha256": BUNDLE,
            },
            **changes,
        )
        return directory, pinned, commit

    def pair_evidence(self, head, row="PASSED"):
        stages = {stage: "PASSED" for stage in (*PILOT_STAGES, "journeys")}
        if row is not None:
            stages["hosted_accept"] = row
        self.pilot_evidence(stages=stages, sha=head)

    def test_a_pair_head_ships_the_admitted_pair_and_needs_its_row_passed(self):
        from test_installed_pair import write_pair

        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        head = self.pair_head(sink_commit, sink_sha256)
        pair, pinned, source_commit = self.real_pair()
        extra = (
            "--sink-repo",
            str(sink),
            "--pair",
            str(pair),
            "--pair-receipt-sha256",
            pinned,
        )
        for row, expected in (("PASSED", 0), ("FAILED", 1), (None, 1)):
            with self.subTest(row=row):
                self.calls.clear()
                self.pair_evidence(head, row)
                code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
                self.assertEqual(code, expected, receipt)
                self.assertEqual(receipt["stages"]["hosted_accept"], row or "MISSING")
        installed = receipt["installed_pair"]
        self.assertEqual(installed["row"], "hosted_accept")
        self.assertEqual(
            installed["receipt"], {"name": "build-receipt.json", "sha256": pinned}
        )
        self.assertEqual(installed["target"], "linux/amd64")
        [call] = self.calls
        inputs = call["executor_factory"].keywords["release"]
        self.assertEqual(inputs["pair"]["receipt"]["sha256"], pinned)
        self.assertEqual(inputs["private"], "/run/vm-gate-private-" + receipt["run_id"])
        self.assertEqual(installed["private_directory"], inputs["private"])
        # The pair's own source commit ships as a bundle, its digest in the receipt.
        bundle = inputs["pair_source"]["bundle"]
        self.assertEqual(installed["source_bundle_sha256"], digest(bundle.read_bytes()))
        self.assertEqual(
            git(self.root, "bundle", "list-heads", str(bundle)).split(),
            [source_commit, "refs/heads/pair-source"],
        )
        command = call["command"]
        self.assertIn("AWEB_GATE_PAIR_DIR=/opt/vm-gate/release-files/pair", command)
        self.assertIn(
            "AWEB_GATE_PRIVATE_DIR=/run/vm-gate-private-" + receipt["run_id"], command
        )

    def test_a_pair_that_does_not_fit_starts_no_machine(self):
        from test_installed_pair import write_pair

        self.without_hermes_key()
        sink, sink_commit, sink_sha256 = self.sink_repository()
        pair, pinned, _ = self.real_pair()
        arm, arm_pinned, _ = self.real_pair("arm-pair", target="linux/arm64")
        # A pair whose receipt names a commit the operator's repository does not hold.
        foreign = self.root / "foreign-pair"
        foreign_pinned = write_pair(foreign)
        with_row = self.pair_head(sink_commit, sink_sha256)
        without_row = self.pair_head(sink_commit, sink_sha256, row=None)
        sinks = ("--sink-repo", str(sink))
        for name, head, extra, says in (
            ("a pair head without --pair", with_row, sinks, "--pair"),
            (
                "--pair for a head that names no row",
                without_row,
                (*sinks, "--pair", str(pair), "--pair-receipt-sha256", pinned),
                "INSTALLED_PAIR_ROW",
            ),
            (
                "--pair without its receipt pin",
                with_row,
                (*sinks, "--pair", str(pair)),
                "--pair-receipt-sha256",
            ),
            (
                "a receipt pin without --pair",
                with_row,
                (*sinks, "--pair-receipt-sha256", pinned),
                "--pair",
            ),
            (
                "a receipt that is not the pinned one",
                with_row,
                (*sinks, "--pair", str(pair), "--pair-receipt-sha256", "0" * 64),
                "pinned receipt",
            ),
            (
                "a pair for another platform",
                with_row,
                (*sinks, "--pair", str(arm), "--pair-receipt-sha256", arm_pinned),
                "linux/arm64",
            ),
            (
                "a pair whose source commit the operator lacks",
                with_row,
                (
                    *sinks,
                    "--pair",
                    str(foreign),
                    "--pair-receipt-sha256",
                    foreign_pinned,
                ),
                "holds no commit",
            ),
        ):
            with self.subTest(name=name):
                self.calls.clear()
                code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
                self.assertEqual(code, 2, receipt)
                self.assertIn(says, receipt["vm_gate"]["error"])
                self.assertEqual(self.calls, [])

    def test_a_pair_row_on_a_head_without_journeys_is_refused(self):
        self.without_hermes_key()
        head = self.journeys_head(
            PRE_JOURNEY_GATE + 'INSTALLED_PAIR_ROW = "hosted_accept"\n'
        )
        code, receipt = self.invoke("aweb-cloud", sha=head)
        self.assertEqual(code, 2, receipt)
        self.assertIn("journeys", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_only_aweb_cloud_takes_a_pair(self):
        from test_installed_pair import write_pair

        pair = self.root / "pair"
        pinned = write_pair(pair)
        for project_name in ("ac", "aweb"):
            with self.subTest(project=project_name):
                code, receipt = self.invoke(
                    project_name, "--pair", str(pair), "--pair-receipt-sha256", pinned
                )
                self.assertEqual(code, 2, receipt)
                self.assertIn("--pair", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def founder_inputs(self, selector='SELECTABLE = (*STAGES, "founder")\n'):
        self.without_hermes_key()
        sink, commit, digest = self.sink_repository()
        head = self.journeys_head(journey_gate(commit, digest) + selector)
        pair, pin, _ = self.real_pair()
        return head, (
            "--diagnostic",
            "hosted-founder",
            "--intent",
            "branch",
            "--sink-repo",
            str(sink),
            "--pair",
            str(pair),
            "--pair-receipt-sha256",
            pin,
        )

    def test_founder_diagnostic_has_its_own_receipt_and_three_rows(self):
        head, extra = self.founder_inputs()
        self.pilot_evidence(
            stages={s: "PASSED" for s in ("tool-image", "image", "founder")}, sha=head
        )
        code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
        self.assertEqual(code, 0, receipt)
        self.assertEqual(receipt["kind"], "hosted-founder-diagnostic")
        self.assertEqual(receipt["scope"], "diagnostic")
        self.assertFalse(receipt["release_qualified"])
        self.assertEqual(receipt["requested_stages"], ["image", "founder"])
        self.assertEqual(set(receipt["stages"]), {"tool-image", "image", "founder"})
        self.assertEqual(receipt["installed_pair"]["row"], "founder")
        [call] = self.calls
        self.assertIn("'GATE_STAGES=image founder'", call["command"])
        self.assertIn("AWEB_GATE_PAIR_DIR=", call["command"])
        self.assertNotIn("FOUNDER_PAIR", call["command"])
        inputs = call["executor_factory"].keywords["release"]
        self.assertEqual(
            inputs["private"], receipt["installed_pair"]["private_directory"]
        )
        self.assertIsNotNone(inputs["pair_source"])
        self.assertIsNotNone(inputs["sink"])

    def test_founder_diagnostic_requires_every_row_and_refuses_other_coverage(self):
        head, extra = self.founder_inputs()
        cases = [
            {"image": "PASSED", "founder": "PASSED"},
            {"tool-image": "PASSED", "image": "PASSED"},
            {"tool-image": "PASSED", "image": "PASSED", "founder": "FAILED"},
            {
                "tool-image": "PASSED",
                "image": "PASSED",
                "founder": "PASSED",
                "checks": "PASSED",
            },
        ]
        for stages in cases:
            self.pilot_evidence(stages=stages, sha=head)
            code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
            self.assertEqual(code, 1, receipt)
            self.assertTrue(any(v != "PASSED" for v in receipt["stages"].values()))

    def test_founder_diagnostic_refuses_release_generic_selector_and_wrong_project(
        self,
    ):
        head, extra = self.founder_inputs()
        for project_name, more in [
            ("aweb-cloud", ("--intent", "train")),
            ("aweb-cloud", ("--image", PILOT_INDEX)),
            ("aweb-cloud", ("--stages", "image founder")),
            ("aweb-cloud", ("--command", "true")),
            ("aweb", ()),
        ]:
            code, receipt = self.invoke(
                project_name, *extra, *more, sha=head, repo=self.cloud
            )
            self.assertEqual(code, 2, receipt)
        self.assertEqual(self.calls, [])

    def test_founder_diagnostic_source_selector_is_read_before_runtime(self):
        for selector in [
            "",
            "SELECTABLE = STAGES\n",
            'SELECTABLE = (*STAGES, "founder")\nSELECTABLE = ()\n',
        ]:
            # Fresh source and sink per subcase, keeping an unsupported selector out of the runtime.
            if selector:
                text = (self.cloud / "scripts/gate.py").read_text()
                text = text[: text.find("SELECTABLE")] if "SELECTABLE" in text else text
                (self.cloud / "scripts/gate.py").write_text(text + selector)
                git(self.cloud, "add", ".")
                git(self.cloud, "commit", "-qm", "unsupported selector")
                head = git(self.cloud, "rev-parse", "HEAD")
            else:
                head, extra = self.founder_inputs()
                text = (
                    (self.cloud / "scripts/gate.py")
                    .read_text()
                    .replace('SELECTABLE = (*STAGES, "founder")\n', "")
                )
                (self.cloud / "scripts/gate.py").write_text(text)
                git(self.cloud, "add", ".")
                git(self.cloud, "commit", "-qm", "no optional selector")
                head = git(self.cloud, "rev-parse", "HEAD")
            code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
            self.assertEqual(code, 2, receipt)
        self.assertEqual(self.calls, [])

    def test_founder_as_a_default_stage_is_read_as_a_selectable_founder(self):
        """Cloud 76ecac75's form: founder in the default STAGES, SELECTABLE = STAGES and INSTALLED_PAIR_ROW, read
        from source; the diagnostic still runs exactly image and founder."""
        head, extra = self.founder_inputs(selector="")
        text = (self.cloud / "scripts/gate.py").read_text()
        text = text.replace(
            'STAGES = ("checks", "storage", "image", "journeys")\n',
            'STAGES = ("checks", "storage", "image", "journeys", "founder")\nSELECTABLE = STAGES\n'
            'INSTALLED_PAIR_ROW = "founder"\n',
        )
        (self.cloud / "scripts/gate.py").write_text(text)
        git(self.cloud, "add", ".")
        git(self.cloud, "commit", "-qm", "founder is a default stage")
        head = git(self.cloud, "rev-parse", "HEAD")
        release.require_founder_selector(self.cloud, head)
        self.assertEqual(release.installed_pair_row(self.cloud, head), "founder")

    def test_selectable_stages_without_a_default_founder_is_still_refused(self):
        head, _ = self.founder_inputs(selector="SELECTABLE = STAGES\n")
        with self.assertRaises(Refused):
            release.require_founder_selector(self.cloud, head)

    def test_founder_diagnostic_keeps_native_refusal_and_infrastructure_outcomes(self):
        head, extra = self.founder_inputs()
        for suite, code_expected in [("1", 1), ("2", 2), ("70", 70)]:
            self.pilot_evidence(
                stages={s: "PASSED" for s in ("tool-image", "image", "founder")},
                suite=suite,
                sha=head,
            )
            code, receipt = self.invoke("aweb-cloud", *extra, sha=head)
            self.assertEqual(code, code_expected, receipt)
            self.assertEqual(receipt["suite_exit"], int(suite))
            self.assertEqual(receipt["scope"], "diagnostic")
            self.assertFalse(receipt["release_qualified"])

    def test_founder_diagnostic_wrong_pair_pin_stops_before_runtime(self):
        head, extra = self.founder_inputs()
        code, receipt = self.invoke(
            "aweb-cloud", *extra, "--pair-receipt-sha256", "0" * 64, sha=head
        )
        self.assertEqual(code, 2, receipt)
        self.assertEqual(self.calls, [])

    def test_optional_founder_does_not_weaken_full_project_rules(self):
        head, extra = self.founder_inputs()
        # The optional founder stage declares no INSTALLED_PAIR_ROW for ordinary journeys.
        full = extra[4:]
        code, receipt = self.invoke("aweb-cloud", *full, sha=head)
        self.assertEqual(code, 2, receipt)
        self.assertIn("no INSTALLED_PAIR_ROW", receipt["vm_gate"]["error"])
        self.assertNotIn("diagnostic", receipt)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
