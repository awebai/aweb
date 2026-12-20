"""Cloud's gate in one guest, and the helpers both projects use, against real Git and real shell."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vm_gate import budget, release
from vm_gate.errors import Infrastructure, Refused
from vm_gate.cli import main
from oci_fixture import cloud_archive
from test_config import hashes
from test_source import GitFixture, git


def commit(repo, name, text="x"):
    (repo / name).write_text(text)
    git(repo, "add", name)
    git(repo, "commit", "-m", name)
    return git(repo, "rev-parse", "HEAD")


# The pilot's scripts/gate.py stage line before and after its journeys stage, with the mail sink it pins.
PRE_JOURNEY_GATE = 'STAGES = ("checks", "storage", "image")\n'


def journey_gate(commit, digest, file="scripts/journey_mail_sink.py"):
    return (
        'STAGES = ("checks", "storage", "image", "journeys")\n'
        f'SINK_FILE = "{file}"\n'
        f'SINK_COMMIT = "{commit}"\n'
        f'SINK_SHA256 = "{digest}"\n'
    )


class CloudFixture(GitFixture):
    """Cloud's origin, a release checkout whose commit C sits on main, and a teammate."""

    def setUp(self):
        super().setUp()
        self.cloud_origin = self.root / "cloud.git"
        git(self.root, "init", "--bare", "-b", "main", str(self.cloud_origin))
        self.cloud = self.root / "cloud"
        git(self.root, "clone", str(self.cloud_origin), str(self.cloud))
        for repo in (self.cloud,):
            git(repo, "config", "user.email", "fixture@example.invalid")
            git(repo, "config", "user.name", "Fixture")
        # Cloud's gate as the pilot's commits before its journeys stage have it.
        (self.cloud / "scripts").mkdir()
        (self.cloud / "scripts/gate.py").write_text(PRE_JOURNEY_GATE)
        git(self.cloud, "add", "scripts/gate.py")
        self.cloud_main = commit(self.cloud, "base")
        git(self.cloud, "push", "origin", "HEAD:main")
        # make release pins: the version commit C on top of real main.
        self.cloud_sha = commit(self.cloud, "version", "0.8.86")

    def train_head(self):
        """A train head several commits over main, as train C's is."""
        for name in ("train-1", "train-2", "train-3"):
            head = commit(self.cloud, name)
        return head

    def move_main(self):
        other = self.root / "teammate"
        git(self.root, "clone", str(self.cloud_origin), str(other))
        git(other, "config", "user.email", "fixture@example.invalid")
        git(other, "config", "user.name", "Fixture")
        moved = commit(other, "landed")
        git(other, "push", "origin", "HEAD:main")
        return moved


class ReleaseAdmission(CloudFixture, unittest.TestCase):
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
        (self.files / "aweb-1.27.54-py3-none-any.whl").write_bytes(b"wheel")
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
                    "hetzner": {
                        "platform": "linux/amd64",
                        "server_type": "ccx43",
                        "release_timeout_seconds": 10800,
                    },
                    "antares": {
                        "platform": "linux/arm64",
                        "backend": "native",
                        "root": str(self.root / "antares-jobs"),
                        "release_timeout_seconds": 9000,
                    },
                    "nowhere": {
                        "platform": "linux/amd64",
                        "backend": "teleport",
                        "release_timeout_seconds": 9000,
                    },
                }
            )
        )
        self.receipt = self.root / "gate-receipt.json"
        self.calls = []
        uid = patch("os.geteuid", return_value=501)
        uid.start()
        self.addCleanup(uid.stop)

    def factory(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        raise AssertionError("no machine may start for a refused release")

    def invoke(self, machine="merak", *extra):
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "ac",
                "--repo",
                str(self.cloud),
                "--sha",
                self.cloud_sha,
                "--intent",
                "train",
                "--machine",
                machine,
                "--image",
                "ghcr.io/awebai/ac@sha256:" + "a" * 64,
                "--aweb-source",
                self.sha,
                "--receipt",
                str(self.receipt),
                *extra,
            ],
            factory=self.factory,
            out=io.StringIO(),
        )
        return code, json.loads(self.receipt.read_text())

    def test_moved_main_refuses_before_boot_with_a_receipt(self):
        moved = self.move_main()
        code, receipt = self.invoke()
        self.assertEqual(code, 2)
        self.assertEqual(receipt["exit"], 2)
        self.assertEqual(receipt["vm_gate"]["infrastructure"], "refused")
        self.assertIn("Cloud main moved", receipt["vm_gate"]["error"])
        self.assertIn(moved, receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_an_undeclared_machine_or_backend_is_refused(self):
        for machine, reason in (
            ("elsewhere", "no platform"),
            ("nowhere", "no backend"),
        ):
            with self.subTest(machine=machine):
                code, receipt = self.invoke(machine)
                self.assertEqual(code, 2)
                self.assertIn(reason, receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def factory_for_admission(self):
        class Runtime:
            def run(self):
                return {"exit": 0, "infrastructure": None}

        def factory(**kwargs):
            self.calls.append(kwargs)
            return Runtime()

        self.factory = factory

    def admitted(self, machine):
        def image_archive(image, run_id, out):
            out.write_bytes(b"image")
            return {
                "image": image,
                "member": "sha256:" + "b" * 64,
                "config": "sha256:" + "d" * 64,
                "member_architecture": "amd64",
                "archive_sha256": "0" * 64,
            }

        self.factory_for_admission()
        with patch.object(release, "image_archive", image_archive):
            return self.invoke(machine)

    def invoke_cloud_gate(self, machine="merak"):
        code = main(
            [
                "--config",
                str(self.config),
                "run",
                "--project",
                "ac",
                "--repo",
                str(self.cloud),
                "--sha",
                self.cloud_sha,
                "--intent",
                "train",
                "--machine",
                machine,
                "--receipt",
                str(self.receipt),
            ],
            factory=self.factory,
            out=io.StringIO(),
        )
        return code, json.loads(self.receipt.read_text())

    def test_a_cloud_train_gate_runs_make_gate_with_no_image_and_no_budget(self):
        self.factory_for_admission()

        def no_image(*args, **kwargs):
            raise AssertionError("a Cloud train gate builds and ships no image")

        key = self.root / "hermes.key"
        with (
            patch.object(release, "image_archive", no_image),
            patch.object(release, "hermes_key", lambda path: key),
        ):
            code, receipt = self.invoke_cloud_gate()
        self.assertEqual(len(self.calls), 1, receipt)
        run = self.calls[0]
        self.assertIn("make gate GATE_STAGES=all ", run["command"])
        self.assertIn("AC_CANDIDATE_HERMES_ANTHROPIC_KEY_FILE", run["command"])
        self.assertNotIn("make release-gate", run["command"])
        self.assertNotIn("AC_CANDIDATE_RELEASE_IMAGE", run["command"])
        self.assertNotIn("cloud-image.tar", run["command"])
        # One suite has the whole machine: no split, and no budget passed.
        self.assertNotIn("vm_gate.budget", run["command"])
        self.assertNotIn("GATE_CPUS", run["command"])
        self.assertNotIn("GATE_MEMORY_MIB", run["command"])
        self.assertNotIn("AC_CANDIDATE_AWEB_WHEELS", run["command"])
        inputs = run["executor_factory"].keywords["release"]
        self.assertIsNone(inputs["archive"])
        self.assertEqual(inputs["hermes_key"], key)
        self.assertNotIn("files", inputs)
        self.assertEqual(receipt["command"], "make gate GATE_STAGES=all")
        self.assertEqual(receipt["real_main"], {"ac": self.cloud_main})
        self.assertNotIn("image", receipt)
        self.assertNotIn("files", receipt)
        self.assertEqual(receipt["sha"], self.cloud_sha)

    def test_a_cloud_gate_without_a_hermes_key_refuses_before_boot(self):
        self.key.unlink()
        code, receipt = self.invoke_cloud_gate()
        self.assertEqual(code, 2)
        self.assertIn("hermes_key_file", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_a_cloud_gate_refuses_a_moved_main_like_a_release(self):
        moved = self.move_main()
        code, receipt = self.invoke_cloud_gate()
        self.assertEqual(code, 2)
        self.assertIn("Cloud main moved", receipt["vm_gate"]["error"])
        self.assertIn(moved, receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_each_machine_from_config_is_admitted_on_its_backend(self):
        for machine, server_type, timeout in (
            ("hetzner", "ccx43", 10800),
            ("merak", None, 9000),
        ):
            with self.subTest(machine=machine):
                self.calls.clear()
                code, receipt = self.admitted(machine)
                self.assertEqual(len(self.calls), 1, receipt)
                args = self.calls[0]["args"]
                self.assertEqual(
                    (args.target, args.type, args.timeout),
                    (machine, server_type, timeout),
                )
                self.assertEqual(receipt["machine_platform"], "linux/amd64")
                self.assertEqual(receipt["timeout_seconds"], timeout)
        self.calls.clear()
        code, receipt = self.admitted("antares")
        self.assertEqual(len(self.calls), 1, receipt)
        native = self.calls[0]
        self.assertEqual(native["machine"]["root"], str(self.root / "antares-jobs"))
        self.assertIn("/jobs/x/home", native["script"]("/jobs/x"))
        self.assertEqual(receipt["machine_platform"], "linux/arm64")
        self.assertEqual(receipt["image"]["member_architecture"], "amd64")

    def test_an_arm64_host_refuses_a_member_that_is_not_amd64(self):
        def docker(*argv):
            if argv[:2] == ("buildx", "imagetools"):
                return json.dumps(
                    {
                        "manifests": [
                            {
                                "digest": "sha256:" + "a" * 64,
                                "platform": {"os": "linux", "architecture": "amd64"},
                            },
                            {
                                "digest": "sha256:" + "e" * 64,
                                "platform": {"os": "linux", "architecture": "arm64"},
                            },
                        ]
                    }
                )
            if argv[0] == "save":
                write_archive(Path(argv[2]), "arm64")
            return ""

        self.factory_for_admission()
        with patch.object(release, "docker", docker):
            code, receipt = self.invoke("antares")
        self.assertEqual(code, 2)
        self.assertIn("arm64, not amd64", receipt["vm_gate"]["error"])
        self.assertEqual(self.calls, [])

    def test_a_shared_hermes_key_is_refused(self):
        self.key.chmod(0o644)
        code, receipt = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn("hermes_key_file", receipt["vm_gate"]["error"])

    def test_a_gate_admits_a_train_head_over_real_main_and_bundles_both(self):
        head = self.train_head()
        with self.assertRaisesRegex(Refused, "Cloud main moved"):
            release.cloud_main(self.cloud, head)
        recorded = release.cloud_main(self.cloud, head, gate=True)
        self.assertEqual(recorded["real_main"], {"ac": self.cloud_main})
        out = self.root / "train.bundle"
        release.cloud_bundle(self.cloud, head, out, main=self.cloud_main)
        bare = self.root / "train-restore.git"
        git(self.root, "init", "--quiet", "--bare", str(bare))
        git(bare, "fetch", "--quiet", str(out), "refs/*:refs/*")
        self.assertEqual(git(bare, "rev-parse", "refs/heads/main"), self.cloud_main)
        self.assertEqual(git(bare, "rev-parse", "refs/heads/candidate"), head)

    def test_a_gate_refuses_a_head_without_real_main_in_its_history(self):
        git(self.cloud, "checkout", "--quiet", "--orphan", "unrelated")
        unrelated = commit(self.cloud, "unrelated")
        with self.assertRaisesRegex(Refused, "not over real main"):
            release.cloud_main(self.cloud, unrelated, gate=True)

    def test_the_admission_fetch_uses_the_operators_git_environment(self):
        # The origin is reachable only through the operator's own git config,
        # as a private GitHub origin is reachable only through its agent.
        home = self.root / "operator-home"
        home.mkdir()
        (home / ".gitconfig").write_text(
            f'[url "{self.cloud_origin}"]\n\tinsteadOf = git@example.invalid:ac.git\n'
        )
        git(self.cloud, "remote", "set-url", "origin", "git@example.invalid:ac.git")
        with patch.dict(
            os.environ, {"HOME": str(home), "SSH_AUTH_SOCK": "/agent.sock"}
        ):
            environment = release.operator_git_environment()
            self.assertEqual(environment["HOME"], str(home))
            self.assertEqual(environment["SSH_AUTH_SOCK"], "/agent.sock")
            with self.assertRaises(Infrastructure):
                release.git(self.cloud, "fetch", "--quiet", "origin", "main")
            recorded = release.cloud_main(self.cloud, self.cloud_sha)
        self.assertEqual(recorded["real_main"], {"ac": self.cloud_main})

    def test_the_guest_environment_carries_no_operator_credentials(self):
        with patch.dict(
            os.environ, {"HOME": "/Users/operator", "SSH_AUTH_SOCK": "/agent.sock"}
        ):
            script = release.guest_script(
                cloud_sha=self.cloud_sha,
                bundle_sha256="0" * 64,
                archive_sha256="1" * 64,
                image="ghcr.io/awebai/ac@sha256:" + "a" * 64,
                member="sha256:" + "b" * 64,
                lock_source_sha=self.sha,
            )
        for marker in ("SSH_AUTH_SOCK", "/agent.sock", "/Users/operator", "insteadOf"):
            self.assertNotIn(marker, script)

    def test_release_commit_on_real_main_records_main(self):
        self.assertEqual(
            release.cloud_main(self.cloud, self.cloud_sha),
            {"real_main": {"ac": self.cloud_main}, "ac_parent_of_c": self.cloud_main},
        )


class CloudBundle(CloudFixture, unittest.TestCase):
    def test_bundle_main_is_the_release_commit_and_cloud_refs_are_untouched(self):
        refs = git(self.cloud, "for-each-ref")
        bundle = self.root / "cloud.bundle"
        digest = release.cloud_bundle(self.cloud, self.cloud_sha, bundle)
        self.assertEqual(digest, hashlib.sha256(bundle.read_bytes()).hexdigest())
        self.assertEqual(git(self.cloud, "for-each-ref"), refs)
        # The guest's way in: fetch the bundle's main into a fresh origin. A
        # bundle carries no HEAD, so git before 2.40 cannot clone one directly.
        self.assertEqual(
            git(self.root, "bundle", "list-heads", str(bundle)),
            f"{self.cloud_sha} refs/heads/main",
        )
        origin = self.root / "origin.git"
        git(self.root, "init", "--quiet", "--bare", str(origin))
        git(origin, "fetch", "--quiet", str(bundle), "refs/heads/main:refs/heads/main")
        self.assertEqual(git(origin, "rev-parse", "main"), self.cloud_sha)


def write_archive(path, architecture):
    """A docker save archive holding one image config of the given architecture."""
    config = json.dumps({"architecture": architecture, "os": "linux"}).encode()
    digest = hashlib.sha256(config).hexdigest()
    manifest = json.dumps([{"Config": "blobs/sha256/" + digest}]).encode()
    with tarfile.open(path, "w") as tar:
        for name, data in (
            ("manifest.json", manifest),
            ("blobs/sha256/" + digest, config),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return "sha256:" + digest


class ArchiveConfig(unittest.TestCase):
    def test_config_digest_and_architecture_come_from_the_saved_image(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "image.tar"
            digest = write_archive(archive, "amd64")
            self.assertEqual(release.archive_config(archive), (digest, "amd64"))
            self.assertEqual(release.shipped_member(archive), (digest, "amd64"))
            write_archive(archive, "arm64")
            with self.assertRaises(release.Refused):
                release.shipped_member(archive)


class ExportedImageArchive(unittest.TestCase):
    """The release image from its own OCI export, as the archive a registry pull would have saved."""

    REVISION = "c" * 40

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.export, self.out = self.root / "export.tar", self.root / "out.tar"

    def resolve(self, index, revision=None):
        return release.exported_image_archive(
            f"ghcr.io/x/y@{index}",
            self.export,
            revision or self.REVISION,
            "vm-1",
            self.out,
        )

    def test_the_amd64_member_is_saved_under_the_run_tag(self):
        made = cloud_archive(self.export, self.REVISION)
        resolved = self.resolve(made["index"])
        self.assertEqual(
            resolved,
            {
                "image": f"ghcr.io/x/y@{made['index']}",
                "member": made["manifest"],
                "config": made["config"],
                "member_architecture": "amd64",
                "archive_sha256": hashlib.sha256(self.out.read_bytes()).hexdigest(),
            },
        )
        with tarfile.open(self.out) as tar:
            [named] = json.load(tar.extractfile("index.json"))["manifests"]
            [saved] = json.load(tar.extractfile("manifest.json"))
            blobs = {n for n in tar.getnames() if n.startswith("blobs/")}
            for name in blobs:
                data = tar.extractfile(name).read()
                self.assertEqual(hashlib.sha256(data).hexdigest(), Path(name).name)
            manifest = json.load(
                tar.extractfile("blobs/sha256/" + made["manifest"].split(":")[1])
            )
        self.assertEqual(named["digest"], made["manifest"])
        self.assertEqual(
            named["annotations"]["io.containerd.image.name"], "ghcr.io/x/y:gate-vm-1"
        )
        self.assertEqual(saved["RepoTags"], ["ghcr.io/x/y:gate-vm-1"])
        layers = [d["digest"].split(":")[1] for d in manifest["layers"]]
        self.assertEqual(saved["Layers"], ["blobs/sha256/" + d for d in layers])
        # The other platform and the attestations stay out of the guest.
        self.assertEqual(
            {Path(n).name for n in blobs},
            {made["manifest"].split(":")[1], made["config"].split(":")[1], *layers},
        )

    def test_another_index_revision_or_platform_is_refused(self):
        made = cloud_archive(self.export, self.REVISION)
        with self.assertRaisesRegex(Refused, "not the image"):
            self.resolve("sha256:" + "0" * 64)
        with self.assertRaisesRegex(Refused, "revision"):
            self.resolve(made["index"], "d" * 40)
        made = cloud_archive(self.export, self.REVISION, platforms=("arm64",))
        with self.assertRaisesRegex(Refused, "linux/amd64"):
            self.resolve(made["index"])
        self.assertFalse(self.out.exists())

    def test_a_blob_that_is_not_its_digest_is_refused(self):
        made = cloud_archive(self.export, self.REVISION)
        layout = made["layout"]
        layout.blobs[made["config"]] += b" "
        layout.write(
            self.export,
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": made["index"],
                "size": len(layout.blobs[made["index"]]),
            },
        )
        with self.assertRaisesRegex(Refused, "is not its digest"):
            self.resolve(made["index"])

    def test_a_file_that_is_no_layout_is_refused(self):
        self.export.write_bytes(b"not a tar")
        with self.assertRaisesRegex(Refused, "not a readable OCI layout"):
            self.resolve("sha256:" + "0" * 64)


STUB_MAKE = """#!/bin/bash
# Records the environment each suite ran with, and fails a suite on request.
target="$1"
env | sort > "$STUB_RECORD/$target.env"
pwd > "$STUB_RECORD/$target.pwd"
printf '%s\n' "$@" > "$STUB_RECORD/$target.args"
case "$target" in
  release-gate|gate) sleep "${CLOUD_SLEEP:-0}"; exit "${CLOUD_EXIT:-0}" ;;
  candidate-gate) exit "${AWEB_EXIT:-0}" ;;
esac
exit 99
"""
# A guest engine of 12 CPUs and 60 GiB.
STUB_DOCKER = """#!/bin/bash
case "$*" in
  *NCPU*) echo "12 64424509440" ;;
  *Architecture*) echo x86_64 ;;
  *) exit 99 ;;
esac
"""
STUB_UV = """#!/bin/bash
# uv build --quiet --wheel --sdist --out-dir DIR PROJECT: writes PROJECT's files.
out="$6"; project="$7"
case "$project" in
  server) printf 'wheel' > "$out/aweb-1.27.54-py3-none-any.whl" ;;
  awid) printf 'other' > "$out/awid_service-0.5.43-py3-none-any.whl" ;;
esac
"""


@unittest.skipUnless(shutil.which("sha256sum"), "needs sha256sum")
class GuestScript(CloudFixture, unittest.TestCase):
    """The guest script itself, run in place of the guest with stub make and uv."""

    def setUp(self):
        super().setUp()
        self.remote = self.root / "opt"
        self.logs = self.root / "logs"
        self.home = self.root / "home"
        self.stubs = self.root / "stubs"
        self.record = self.root / "record"
        for d in (self.remote, self.logs, self.home, self.stubs, self.record):
            d.mkdir()
        git(self.root, "clone", "--quiet", str(self.repo), str(self.remote / "source"))
        git(self.remote / "source", "checkout", "--quiet", self.sha)
        self.bundle = release.cloud_bundle(
            self.cloud, self.cloud_sha, self.remote / "cloud.bundle"
        )
        (self.remote / "cloud-image.tar").write_bytes(b"image")
        self.archive = hashlib.sha256(b"image").hexdigest()
        for name, text in (
            ("make", STUB_MAKE),
            ("uv", STUB_UV),
            ("docker", STUB_DOCKER),
        ):
            (self.stubs / name).write_text(text)
            (self.stubs / name).chmod(0o755)

    def run_script(self, **env):
        script = release.guest_script(
            cloud_sha=self.cloud_sha,
            bundle_sha256=self.bundle,
            archive_sha256=self.archive,
            image="ghcr.io/awebai/ac@sha256:" + "a" * 64,
            member="sha256:" + "b" * 64,
            lock_source_sha=self.sha,
            remote=str(self.remote),
            logs=str(self.logs),
            home=str(self.home),
            key="/run/key",
        )
        environment = {
            "PATH": f"{self.stubs}:{os.environ['PATH']}",
            "HOME": str(self.home),
            "STUB_RECORD": str(self.record),
            "AWEB_GATE_LEDGER": str(self.root / "aweb-ledger.tsv"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "PYTHONPATH": str(Path(release.__file__).resolve().parents[1]),
            **env,
        }
        return subprocess.run(
            ["bash", "-c", script], env=environment, capture_output=True, text=True
        )

    def suite_env(self, target):
        return dict(
            line.split("=", 1)
            for line in (self.record / f"{target}.env").read_text().splitlines()
            if "=" in line
        )

    def test_a_descendant_imports_only_the_pinned_annotated_rollback_tag(self):
        ref = release.CLOUD_ROLLBACK_TEST_TAG_REF
        git(self.cloud, "tag", "-a", "v0.2.1", self.cloud_main, "-m", "prior release")
        expected_tag = git(self.cloud, "rev-parse", ref + "^{tag}")
        git(self.cloud, "tag", "-a", "v0.2.1", self.cloud_main, "-f", "-m", "wrong tag")
        wrong_tag = git(self.cloud, "rev-parse", ref + "^{tag}")
        self.cloud_sha = self.train_head()
        bundle = self.remote / "cloud.bundle"
        with patch.multiple(release, CLOUD_ROLLBACK_TEST_TAG=expected_tag,
                            CLOUD_ROLLBACK_TEST_COMMIT=self.cloud_main):
            self.bundle = release.cloud_bundle(self.cloud, self.cloud_sha, bundle)
            self.assertEqual(set(git(self.cloud, "bundle", "list-heads", str(bundle)).splitlines()),
                             {f"{self.cloud_sha} refs/heads/main", f"{expected_tag} {ref}"})
            self.assertEqual(git(self.cloud, "rev-parse", ref), wrong_tag)
            result = self.run_script()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(git(self.home / "cloud-source", "rev-parse", ref + "^{tag}"), expected_tag)
            self.assertEqual(git(self.home / "cloud-source", "rev-parse", ref + "^{commit}"), self.cloud_main)

            for tag in (None, wrong_tag):
                with self.subTest(tag=tag):
                    refs = ["refs/heads/main"]
                    if tag:
                        refs.append(ref)
                    git(self.cloud, "bundle", "create", str(bundle), *refs)
                    self.bundle = release.sha256(bundle)
                    (self.record / "release-gate.pwd").unlink(missing_ok=True)
                    self.assertEqual(self.run_script().returncode, 70)
                    self.assertFalse((self.record / "release-gate.pwd").exists())

            with patch.object(release, "CLOUD_ROLLBACK_TEST_TAG", "f" * 40):
                with self.assertRaisesRegex(Refused, "verified annotated v0.2.1"):
                    release.cloud_bundle(self.cloud, self.cloud_sha, bundle)

    def test_an_unrelated_head_omits_the_rollback_tag(self):
        self.cloud_sha = git(self.cloud, "commit-tree", "HEAD^{tree}", "-m", "unrelated")
        bundle = self.remote / "cloud.bundle"
        with patch.multiple(release, CLOUD_ROLLBACK_TEST_TAG="f" * 40,
                            CLOUD_ROLLBACK_TEST_COMMIT=self.cloud_main):
            self.bundle = release.cloud_bundle(self.cloud, self.cloud_sha, bundle)
            self.assertEqual(git(self.cloud, "bundle", "list-heads", str(bundle)),
                             f"{self.cloud_sha} refs/heads/main")
            result = self.run_script()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(git(self.home / "cloud-source", "tag", "--list"), "")

    def test_the_cloud_release_gate_runs_alone_with_its_own_inputs(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        cloud = self.suite_env("release-gate")
        self.assertFalse((self.record / "candidate-gate.env").exists())
        self.assertEqual(
            (self.record / "release-gate.pwd").read_text().strip(),
            str(self.home / "cloud-source"),
        )
        self.assertEqual(
            git(self.home / "cloud-source", "rev-parse", "HEAD"), self.cloud_sha
        )
        self.assertEqual(
            git(self.home / "cloud-source", "rev-parse", "origin/main"), self.cloud_sha
        )
        # Cloud's gate keeps its own ledger.
        self.assertEqual(
            cloud["AWEB_GATE_LEDGER"], str(self.logs / "release/cloud/ledger.tsv")
        )
        self.assertEqual(
            cloud["AC_CANDIDATE_RELEASE_IMAGE_MEMBER"], "sha256:" + "b" * 64
        )
        self.assertEqual(
            cloud["AC_CANDIDATE_RELEASE_IMAGE_ARCHIVE"],
            str(self.remote / "cloud-image.tar"),
        )
        self.assertEqual(cloud["AC_CANDIDATE_AWEB_LOCK_SOURCE_SHA"], self.sha)
        self.assertEqual(cloud["AC_CANDIDATE_HERMES_ANTHROPIC_KEY_FILE"], "/run/key")
        self.assertNotIn("AC_CANDIDATE_AWEB_WHEELS", cloud)
        self.assertNotIn("AC_CANDIDATE_AWEB_WHEELS_SOURCE_SHA", cloud)
        self.assertEqual((self.logs / "release/cloud/exit").read_text(), "0\n")

    def test_a_cloud_train_gate_runs_make_gate_and_passes_no_budget(self):
        bundle = release.cloud_bundle(
            self.cloud,
            self.cloud_sha,
            self.remote / "cloud.bundle",
            main=self.cloud_main,
        )
        script = release.guest_script(
            cloud_sha=self.cloud_sha,
            bundle_sha256=bundle,
            archive_sha256=None,
            image=None,
            member=None,
            lock_source_sha=None,
            remote=str(self.remote),
            logs=str(self.logs),
            home=str(self.home),
            cloud_target="gate",
        )
        (self.remote / "cloud-image.tar").unlink()
        environment = {
            "PATH": f"{self.stubs}:{os.environ['PATH']}",
            "HOME": str(self.home),
            "STUB_RECORD": str(self.record),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "PYTHONPATH": str(Path(release.__file__).resolve().parents[1]),
        }
        result = subprocess.run(
            ["bash", "-c", script], env=environment, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        cloud = self.suite_env("gate")
        self.assertFalse((self.record / "release-gate.env").exists())
        self.assertFalse((self.record / "candidate-gate.env").exists())
        self.assertNotIn("AC_CANDIDATE_RELEASE_IMAGE", cloud)
        self.assertEqual(
            cloud["AC_CANDIDATE_HERMES_ANTHROPIC_KEY_FILE"], release.GUEST_KEY
        )
        self.assertEqual(
            (self.record / "gate.args").read_text().split(), ["gate", "GATE_STAGES=all"]
        )
        # Cloud's gate sizes itself from its own machine.
        self.assertNotIn("GATE_CPUS", cloud)
        self.assertNotIn("GATE_MEMORY_MIB", cloud)
        self.assertFalse((self.logs / "release/split.json").exists())
        self.assertEqual((self.logs / "release/cloud/exit").read_text(), "0\n")

    def test_a_cloud_gate_checks_the_train_head_out_over_real_main(self):
        head = self.train_head()
        bundle = release.cloud_bundle(
            self.cloud, head, self.remote / "cloud.bundle", main=self.cloud_main
        )
        script = release.guest_script(
            cloud_sha=head,
            bundle_sha256=bundle,
            archive_sha256=None,
            image=None,
            member=None,
            lock_source_sha=None,
            remote=str(self.remote),
            logs=str(self.logs),
            home=str(self.home),
            cloud_target="gate",
        )
        environment = {
            "PATH": f"{self.stubs}:{os.environ['PATH']}",
            "HOME": str(self.home),
            "STUB_RECORD": str(self.record),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "PYTHONPATH": str(Path(release.__file__).resolve().parents[1]),
        }
        result = subprocess.run(
            ["bash", "-c", script], env=environment, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        origin = self.home / "cloud-origin"
        self.assertEqual(git(origin, "rev-parse", "refs/heads/candidate"), head)
        self.assertEqual(git(origin, "rev-parse", "refs/heads/main"), self.cloud_main)
        source = self.home / "cloud-source"
        self.assertEqual(git(source, "rev-parse", "HEAD"), head)
        self.assertEqual(git(source, "rev-parse", "origin/main"), self.cloud_main)
        self.assertEqual((self.record / "gate.pwd").read_text().strip(), str(source))

    def test_an_unknown_cloud_target_is_refused(self):
        with self.assertRaises(ValueError):
            release.guest_script(
                cloud_sha=self.cloud_sha,
                bundle_sha256=self.bundle,
                archive_sha256=None,
                image=None,
                member=None,
                lock_source_sha=None,
                cloud_target="deploy",
            )

    def test_a_cloud_release_gate_passes_no_budget(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        cloud = self.suite_env("release-gate")
        self.assertNotIn("GATE_CPUS", cloud)
        self.assertNotIn("GATE_MEMORY_MIB", cloud)

    def test_a_red_suite_makes_the_job_red_and_its_exit_is_kept(self):
        result = self.run_script(CLOUD_EXIT="3")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual((self.logs / "release/cloud/exit").read_text(), "3\n")

    def test_a_changed_bundle_stops_the_job_before_any_suite(self):
        # Still a valid bundle whose main is the release commit, with other bytes.
        git(self.cloud, "branch", "extra", self.cloud_main)
        bundle = self.remote / "cloud.bundle"
        bundle.unlink()
        self.assertEqual(git(self.cloud, "rev-parse", "main"), self.cloud_sha)
        git(self.cloud, "bundle", "create", str(bundle), "main", "extra")
        result = self.run_script()
        self.assertEqual(result.returncode, 70)
        self.assertFalse((self.record / "release-gate.env").exists())


@unittest.skipUnless(shutil.which("sha256sum"), "needs sha256sum")
class NativeJob(CloudFixture, unittest.TestCase):
    """The native path end to end on this machine, with stub make and uv."""

    def setUp(self):
        super().setUp()
        from vm_gate.source import prepare

        self.directory = self.root / "state/runs/vm-native"
        self.directory.mkdir(parents=True)
        self.source = prepare(
            self.repo, self.sha, self.directory, observed=self.observed
        )
        stubs = self.root / "stubs"
        stubs.mkdir()
        for name, text in (
            ("make", STUB_MAKE),
            ("uv", STUB_UV),
            ("docker", STUB_DOCKER),
        ):
            (stubs / name).write_text(text)
            (stubs / name).chmod(0o755)
        self.record = self.root / "record"
        self.record.mkdir()
        environment = patch.dict(
            os.environ,
            {
                "PATH": f"{stubs}:{os.environ['PATH']}",
                "STUB_RECORD": str(self.record),
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        # The job inherits this process's environment. Inside a gate lane the
        # runner exports its own budget; clear it so the test sees only what
        # the Cloud script sets (patch.dict restores it on stop).
        for name in ("GATE_CPUS", "GATE_MEMORY_MIB"):
            os.environ.pop(name, None)
        self.bundle = self.root / "cloud.bundle"
        bundle_sha256 = release.cloud_bundle(self.cloud, self.cloud_sha, self.bundle)
        self.archive = self.root / "cloud-image.tar"
        self.archive.write_bytes(b"image")
        key = self.root / "key"
        key.write_text("test-only")
        key.chmod(0o600)
        ledger = self.root / "ledger.tsv"
        ledger.write_text("")
        self.jobs = self.root / "jobs"
        self.jobs.mkdir()
        from vm_gate.native import NativeRuntime

        self.runtime = lambda timeout: NativeRuntime(
            config={"ledger": str(ledger), "owner": "seat"},
            directory=self.directory,
            source=self.source,
            script=lambda job: release.guest_script(
                cloud_sha=self.cloud_sha,
                bundle_sha256=bundle_sha256,
                archive_sha256=hashlib.sha256(b"image").hexdigest(),
                image="ghcr.io/awebai/ac@sha256:" + "a" * 64,
                member="sha256:" + "b" * 64,
                lock_source_sha=self.sha,
                remote=job,
                logs=job + "/logs",
                home=job + "/home",
                key=job + "/hermes-key",
            ),
            machine={"root": str(self.jobs)},
            inputs={
                "bundle": self.bundle,
                "archive": self.archive,
                "hermes_key": key,
            },
            timeout=timeout,
        )

    def test_the_cloud_gate_runs_on_the_host_and_the_evidence_comes_back(self):
        result = self.runtime(120).run()
        self.assertEqual(result["exit"], 0, result)
        self.assertIsNone(result["infrastructure"])
        self.assertEqual(result["ledger_rows_imported"], 0)
        evidence = self.directory / "evidence/var/log/vm-gate/release"
        self.assertEqual((evidence / "cloud" / "exit").read_text(), "0\n")
        self.assertFalse((evidence / "aweb").exists())
        job = Path(result["job"])
        self.assertFalse((job / "hermes-key").exists())
        self.assertFalse((job / "cloud-image.tar").exists())
        cloud = (self.record / "release-gate.env").read_text()
        self.assertIn(
            f"AC_CANDIDATE_RELEASE_IMAGE_ARCHIVE={job}/cloud-image.tar", cloud
        )
        self.assertIn(f"AWEB_GATE_LEDGER={job}/logs/release/cloud/ledger.tsv", cloud)
        self.assertNotIn("GATE_CPUS=", cloud)
        self.assertFalse((self.record / "candidate-gate.env").exists())
        self.assertTrue((evidence / "host-architecture").read_text().strip())

    def test_the_deadline_stops_the_job_with_term_and_is_infrastructure(self):
        os.environ["CLOUD_SLEEP"] = "30"
        result = self.runtime(2).run()
        self.assertEqual(result["exit"], 124)
        self.assertEqual(result["infrastructure"], "infrastructure")
        self.assertFalse((Path(result["job"]) / "hermes-key").exists())


class Budget(unittest.TestCase):
    def test_an_override_is_input_and_a_missing_value_is_measured(self):
        with patch.object(budget, "measure", return_value=(12, 51642)):
            self.assertEqual(
                budget.budget_from({}), (12, 51642, "cpus=measured,memory=measured")
            )
            self.assertEqual(
                budget.budget_from({"GATE_CPUS": "6"}),
                (6, 51642, "cpus=input,memory=measured"),
            )
        with patch.object(budget, "measure", side_effect=AssertionError("measured")):
            self.assertEqual(
                budget.budget_from({"GATE_CPUS": "6", "GATE_MEMORY_MIB": "1024"}),
                (6, 1024, "cpus=input,memory=input"),
            )
            # A fractional CPU share is accepted.
            self.assertEqual(
                budget.budget_from({"GATE_CPUS": "5.37", "GATE_MEMORY_MIB": "1024"}),
                (5.37, 1024, "cpus=input,memory=input"),
            )
        for bad in ("0", "0.0", "-1", "1.5.2", "six"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "GATE_CPUS"):
                budget.budget_from({"GATE_CPUS": bad, "GATE_MEMORY_MIB": "1024"})
        with self.assertRaisesRegex(ValueError, "GATE_MEMORY_MIB"):
            budget.budget_from({"GATE_CPUS": "2", "GATE_MEMORY_MIB": "1.5"})


if __name__ == "__main__":
    unittest.main()
