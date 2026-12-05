"""A servers spec's images: the qualified registry export and the Cloud release export.

Admission binds each to its qualifying run as the launcher kept that run: the
completed summary, the spec it ran, the runner's own result and the export
in that run's evidence, all inside the operator's state_root with no link or
traversal on the way. Staging freezes a run-owned copy and reads back its
whole descriptor graph; the guest loads the copy for linux/amd64 and proves
the loaded image by its immutable digest before a step runs.
"""

import copy
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from oci_fixture import cloud_archive, cloud_index, digest, registry_archive
from test_release import commit
from test_source import git
from vm_gate import image_load, images, servers
from vm_gate.errors import Infrastructure, Refused
from vm_gate.servers import ServersExecutor
from test_servers_root import PrepareTransport

REGISTRY_REVISION = "9" * 40
SERVERS_REVISION = "f" * 40
RUN = "vm-" + "1" * 32
ARTIFACT = "b7/export/awid.oci.tar"
CLOUD_REVISION = "c" * 40
CLOUD_RUN = "vm-" + "c" * 32
CLOUD_STEP = "cloud-image-0-1-0"
CLOUD_ARTIFACT = "cloud-image/cloud-oci.tar"
ARTIFACTS = "evidence/var/log/vm-gate/servers/artifacts"


def put(node, path, value):
    """Set a dotted path in nested dicts and lists; None deletes the key."""
    *parents, last = path.split(".")
    for key in parents:
        node = node[int(key)] if isinstance(node, list) else node[key]
    if value is None and isinstance(node, dict):
        node.pop(last, None)
    elif isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value


class QualifyingRun:
    """A completed servers run as the launcher keeps it, its export and the receipt written from it."""

    def __init__(
        self,
        state_root,
        receipt_path,
        *,
        run_id=RUN,
        source="aweb",
        revision=REGISTRY_REVISION,
        step="export",
        artifact=ARTIFACT,
        build=registry_archive,
    ):
        self.state_root = state_root
        self.run_id, self.source, self.revision = run_id, source, revision
        self.step, self.artifact = step, artifact
        self.run_dir = state_root / "runs" / run_id
        self.evidence = self.run_dir / "evidence"
        self.archive = self.run_dir / ARTIFACTS / step / artifact
        self.archive.parent.mkdir(parents=True)
        self.image = build(self.archive, revision)
        self.receipt_path = receipt_path
        self.receipt_path.parent.mkdir(exist_ok=True)
        self.write()

    def write(self, summary=None, qualifying=None, result=None, exit="0", receipt=None):
        archive = digest(self.archive.read_bytes())
        self.qualifying = {
            "sources": {
                "servers": {"commit": SERVERS_REVISION},
                self.source: {"commit": self.revision},
            },
            "steps": [{"name": self.step}],
        }
        for path, value in (qualifying or {}).items():
            put(self.qualifying, path, value)
        spec_bytes = json.dumps(self.qualifying).encode()
        (self.run_dir / "servers-spec.json").write_bytes(spec_bytes)
        self.spec_sha256 = digest(spec_bytes)
        self.raw = {
            "spec_sha256": self.spec_sha256,
            "sources": {
                "servers": {"guest_commit": SERVERS_REVISION, "error": None},
                self.source: {"guest_commit": self.revision, "error": None},
            },
            "registry": {"removed": True},
            "steps": [
                {"name": "build", "verdict": "passed", "artifacts": {}},
                {"name": "qualify", "verdict": "passed", "artifacts": {}},
                {
                    "name": self.step,
                    "verdict": "passed",
                    "artifacts": {self.artifact: archive},
                },
            ],
            "error": None,
        }
        for path, value in (result or {}).items():
            put(self.raw, path, value)
        out = self.evidence / "var/log/vm-gate/servers"
        (out / "result.json").write_text(json.dumps(self.raw))
        (out / "exit").write_text(exit)
        self.summary = {
            "run_id": self.run_id,
            "state": "closed",
            "exit": 0,
            "infrastructure": None,
        }
        for path, value in (summary or {}).items():
            put(self.summary, path, value)
        (self.run_dir / "summary.json").write_text(json.dumps(self.summary))
        written = {
            "project": "servers",
            "run_id": self.run_id,
            "spec_sha256": self.spec_sha256,
            "exit": 0,
            "result_error": None,
            "evidence": str(self.evidence),
            "sources": copy.deepcopy(self.qualifying["sources"]),
            "result": copy.deepcopy(self.raw),
        }
        for path, value in (receipt or {}).items():
            put(written, path, value)
        self.receipt_path.write_text(json.dumps(written))

    def entry(self, **changes):
        entry = {
            "receipt": str(self.receipt_path),
            "receipt_sha256": digest(self.receipt_path.read_bytes()),
            "run_id": self.run_id,
            "spec_sha256": self.spec_sha256,
            "source": self.source,
            "step": self.step,
            "artifact": self.artifact,
            "archive_sha256": digest(self.archive.read_bytes()),
            "manifest": self.image["manifest"],
            "config": self.image["config"],
            "platform": "linux/amd64",
            "revision": self.revision,
        }
        if "index" in self.image:
            entry["index"] = self.image["index"]
        entry.update(changes)
        return entry


class ImageFixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # The canonical path: on macOS the temporary directory is behind /var.
        self.root = Path(self.tmp.name).resolve()
        origin = self.root / "servers-origin"
        origin.mkdir()
        git(origin, "init", "-b", "main")
        git(origin, "config", "user.email", "fixture@example.invalid")
        git(origin, "config", "user.name", "Fixture")
        self.servers_sha = commit(origin, "journey")
        self.bundle = self.root / "servers.bundle"
        git(origin, "bundle", "create", str(self.bundle), "main")
        self.state_root = self.root / "state"
        self.qualified = QualifyingRun(self.state_root, self.root / "receipts/b7.json")
        self.run_dir = self.qualified.run_dir
        self.evidence = self.qualified.evidence
        self.registry_path = self.qualified.archive
        self.receipt_path = self.qualified.receipt_path
        self.cloud = QualifyingRun(
            self.state_root,
            self.root / "receipts/cloud.json",
            run_id=CLOUD_RUN,
            source="cloud",
            revision=CLOUD_REVISION,
            step=CLOUD_STEP,
            artifact=CLOUD_ARTIFACT,
            build=cloud_archive,
        )
        self.approved_cloud = [self.cloud.image["index"]]

    @property
    def registry(self):
        return self.qualified.image

    @registry.setter
    def registry(self, image):
        self.qualified.image = image

    @property
    def qualifying_spec(self):
        return self.qualified.spec_sha256

    def write_run(self, **kwargs):
        self.qualified.write(**kwargs)

    def registry_entry(self, **changes):
        return self.qualified.entry(**changes)

    def spec(self, images=None):
        spec = {
            "sources": {
                "servers": {
                    "bundle": str(self.bundle),
                    "bundle_sha256": digest(self.bundle.read_bytes()),
                    "ref": "refs/heads/main",
                    "commit": self.servers_sha,
                }
            },
            "steps": [
                {
                    "name": "witness",
                    "user": "gateuser",
                    "cwd": "servers",
                    "expect_exit": 0,
                    "command": "true",
                }
            ],
        }
        if images is not None:
            spec["images"] = images
        path = self.root / f"spec-{len(list(self.root.glob('spec-*.json')))}.json"
        path.write_text(json.dumps(spec))
        return path

    def admit(self, images=None, state_root="default", approved_cloud=None):
        return servers.admit(
            self.spec(images),
            self.bundle,
            self.servers_sha,
            (),
            self.state_root if state_root == "default" else state_root,
            self.approved_cloud if approved_cloud is None else approved_cloud,
        )


class Admission(ImageFixture, unittest.TestCase):
    def test_a_spec_without_images_admits_as_it_did(self):
        admitted = self.admit()
        self.assertEqual(admitted["images"], {})
        self.assertEqual(set(admitted["sources"]), {"servers"})

    def test_the_registry_needs_no_cloud_approval(self):
        registry = self.admit({"registry": self.registry_entry()}, approved_cloud=[])[
            "images"
        ]["registry"]
        self.assertEqual(registry["top"], self.registry["manifest"])

    def test_the_qualified_export_is_admitted_from_its_runs_own_evidence(self):
        registry = self.admit({"registry": self.registry_entry()})["images"]["registry"]
        self.assertEqual(registry["top"], self.registry["manifest"])
        self.assertEqual(Path(registry["archive"]), self.registry_path)

    def test_only_the_registry_with_exactly_its_fields_is_admitted(self):
        entry = self.registry_entry()
        missing = dict(entry)
        del missing["revision"]
        for value, reason in (
            ({}, "names the registry"),
            ([], "names the registry"),
            ({"cloud": entry}, "image cloud has missing fields: index"),
            ({"tasks": entry}, "unknown images: tasks"),
            ({"registry": {**entry, "tag": "latest"}}, "unknown fields: tag"),
            (
                {"registry": {**entry, "index": "sha256:" + "1" * 64}},
                "unknown fields: index",
            ),
            ({"registry": missing}, "missing fields: revision"),
            ({"registry": "ghcr.io/x"}, "image registry is an object"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(Refused, reason):
                    self.admit(value)

    def test_the_image_is_linux_amd64_named_by_full_digests_and_its_commit(self):
        for changes, reason in (
            ({"platform": "linux/arm64"}, "linux/amd64"),
            ({"manifest": "sha256:abc"}, "manifest"),
            ({"config": self.registry["config"][:20]}, "config"),
            ({"archive_sha256": "0" * 64}, "archive_sha256"),
            ({"receipt_sha256": "1" * 64}, "receipt_sha256"),
            ({"spec_sha256": "sha256:12"}, "spec_sha256"),
            ({"revision": "9" * 12}, "revision"),
        ):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(Refused, reason):
                    self.admit({"registry": self.registry_entry(**changes)})

    def refused(self, reason, **changes):
        with self.assertRaisesRegex(Refused, reason):
            self.admit({"registry": self.registry_entry(**changes)})

    def test_the_run_step_and_artifact_are_names_inside_the_launchers_custody(self):
        for changes, reason in (
            ({"run_id": "../../escaped-run"}, "run_id"),
            ({"run_id": "vm-" + "1" * 31 + "/"}, "run_id"),
            ({"step": "/etc"}, "step"),
            ({"step": "../export"}, "step"),
            ({"step": "export/b7"}, "step"),
            ({"artifact": "/etc/passwd"}, "artifact"),
            ({"artifact": "b7/../../qualify/b7/awid.json"}, "artifact"),
            ({"artifact": "b7//export/awid.oci.tar"}, "artifact"),
            ({"artifact": "./b7/export/awid.oci.tar"}, "artifact"),
        ):
            with self.subTest(changes=changes):
                self.refused(reason, **changes)
        with self.assertRaisesRegex(Refused, "state_root"):
            self.admit({"registry": self.registry_entry()}, state_root=None)
        with self.assertRaisesRegex(Refused, "state_root"):
            self.admit({"registry": self.registry_entry()}, state_root="state")

    def test_no_link_on_the_way_to_the_export_is_followed(self):
        outside = self.root / "outside"
        shutil.copytree(self.run_dir, outside)
        # The run directory itself a link to an outside copy of the same bytes.
        moved = self.root / "moved-run"
        self.run_dir.rename(moved)
        self.run_dir.symlink_to(outside, target_is_directory=True)
        self.refused("symbolic link")
        self.run_dir.unlink()
        moved.rename(self.run_dir)
        self.admit({"registry": self.registry_entry()})
        # The export a link to an identical file outside the run.
        copy_of_export = self.root / "export-copy.tar"
        shutil.copyfile(self.registry_path, copy_of_export)
        self.registry_path.unlink()
        self.registry_path.symlink_to(copy_of_export)
        self.refused("symbolic link")
        self.registry_path.unlink()
        shutil.copyfile(copy_of_export, self.registry_path)
        # A state_root reached through a link is not the operator's fixed root.
        linked_root = self.root / "linked-state"
        linked_root.symlink_to(self.state_root, target_is_directory=True)
        with self.assertRaisesRegex(Refused, "state_root"):
            self.admit({"registry": self.registry_entry()}, state_root=linked_root)

    def test_the_run_is_judged_by_the_launchers_own_records_not_the_receipt(self):
        for kwargs, reason in (
            ({"summary": {"state": "running"}}, "not completed"),
            ({"summary": {"exit": 1}}, "not completed"),
            ({"summary": {"infrastructure": "boot"}}, "not completed"),
            ({"summary": {"run_id": "vm-" + "2" * 32}}, "not completed"),
            ({"result": {"error": "the runner failed"}}, "runner failed"),
            ({"result": {"spec_sha256": "sha256:" + "8" * 64}}, "guest ran spec"),
            ({"result": {"steps.1.verdict": "failed"}}, "did not pass"),
            ({"result": {"registry.removed": False}}, "did not pass"),
            ({"result": {"sources.aweb.guest_commit": "8" * 40}}, "did not pass"),
            ({"exit": "1"}, "did not pass"),
            ({"exit": ""}, "did not pass"),
            (
                {"result": {"steps.2.artifacts": {ARTIFACT: "sha256:" + "0" * 64}}},
                "kept no",
            ),
            ({"qualifying": {"sources.aweb.commit": "8" * 40}}, "aweb is"),
        ):
            with self.subTest(kwargs=kwargs):
                self.write_run(**kwargs)
                # The receipt matches the records it was written from.
                self.refused(reason)
        self.write_run()
        self.refused("no step deploy", step="deploy")
        self.refused("kept no", step="qualify")
        self.refused("no source tasks", source="tasks")
        self.refused("spec is", spec_sha256="sha256:" + "8" * 64)
        (self.evidence / "var/log/vm-gate/servers/result.json").unlink()
        self.refused("no record")

    def test_a_receipt_that_disagrees_with_the_launchers_records_is_refused(self):
        for receipt, reason in (
            ({"project": "aweb"}, "servers run"),
            ({"run_id": "vm-" + "2" * 32}, "receipt"),
            ({"spec_sha256": "sha256:" + "8" * 64}, "receipt"),
            ({"evidence": str(self.root / "elsewhere/evidence")}, "receipt"),
            ({"exit": 1}, "receipt"),
            ({"result_error": "the runner failed"}, "receipt"),
            ({"result.steps.2.artifacts": {}}, "receipt"),
            ({"result": None}, "receipt"),
        ):
            with self.subTest(receipt=receipt):
                self.write_run(receipt=receipt)
                self.refused(reason)
        self.write_run()
        self.refused("receipt is sha256:", receipt_sha256="sha256:" + "0" * 64)
        # A receipt claiming success cannot stand in for a run that failed.
        self.write_run(
            result={"error": "the runner failed"}, receipt={"result.error": None}
        )
        self.refused("runner failed")

    def test_ordinary_step_admission_is_unchanged_by_images(self):
        path = self.spec({"registry": self.registry_entry()})
        spec = json.loads(path.read_text())
        spec["steps"][0]["user"] = "root"
        path.write_text(json.dumps(spec))
        with self.assertRaisesRegex(Refused, "root runs only in a spec marked"):
            servers.admit(path, self.bundle, self.servers_sha, (), self.state_root)


class Staging(ImageFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.directory = self.root / "state/runs/vm-staging"
        self.directory.mkdir(parents=True)

    def admitted(self):
        return self.admit({"registry": self.registry_entry()})["images"]

    def test_staging_freezes_a_run_owned_copy_and_reads_back_its_whole_graph(self):
        admitted = self.admitted()
        records = images.stage(admitted, self.directory)
        registry = records["registry"]
        staged = Path(admitted["registry"]["staged"])
        self.assertEqual(staged.parent, self.directory / "images")
        self.assertEqual(staged.read_bytes(), self.registry_path.read_bytes())
        self.assertEqual(
            registry["archive_sha256"], digest(self.registry_path.read_bytes())
        )
        self.assertEqual(
            {k: registry[k] for k in ("manifest", "config", "platform", "revision")},
            {
                "manifest": self.registry["manifest"],
                "config": self.registry["config"],
                "platform": "linux/amd64",
                "revision": REGISTRY_REVISION,
            },
        )
        self.assertEqual(
            {k: registry[k] for k in ("run_id", "receipt_sha256", "spec_sha256")},
            {
                "run_id": RUN,
                "receipt_sha256": digest(self.receipt_path.read_bytes()),
                "spec_sha256": self.qualifying_spec,
            },
        )
        self.assertEqual(registry["graph"]["descriptors"], 3)

    def refused(self, admitted, reason):
        with self.assertRaisesRegex(Refused, reason):
            images.stage(admitted, self.directory)
        self.assertFalse((self.directory / "images").exists())

    def test_a_wrong_manifest_config_or_revision_is_refused_and_leaves_no_copy(self):
        for changes, reason in (
            ({"manifest": "sha256:" + "3" * 64}, "names"),
            ({"config": "sha256:" + "3" * 64}, "config is"),
            ({"revision": "3" * 40}, "revision"),
        ):
            with self.subTest(changes=changes):
                admitted = self.admitted()
                admitted["registry"].update(changes)
                admitted["registry"]["top"] = admitted["registry"]["manifest"]
                self.refused(admitted, reason)

    def test_an_export_for_another_platform_is_refused(self):
        self.registry = registry_archive(self.registry_path, REGISTRY_REVISION, "arm64")
        self.write_run()
        self.refused(self.admitted(), "arm64")

    def test_a_blob_that_is_not_its_digest_is_refused(self):
        layout = self.registry["layout"]
        layer = next(d for d, data in layout.blobs.items() if data.startswith(b"layer"))
        layout.blobs[layer] = b"layer tampered"
        manifest = self.registry["manifest"]
        layout.write(
            self.registry_path,
            {
                "digest": manifest,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": len(layout.blobs[manifest]),
            },
        )
        self.write_run()
        self.refused(self.admitted(), "blob " + layer)

    def test_an_archive_whose_layout_names_an_index_is_refused(self):
        layout = self.registry["layout"]
        index = layout.add(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": MANIFEST_TYPE,
                        "digest": self.registry["manifest"],
                        "size": len(layout.blobs[self.registry["manifest"]]),
                        "platform": {"os": "linux", "architecture": "amd64"},
                    }
                ],
            },
            "application/vnd.oci.image.index.v1+json",
        )
        layout.write(self.registry_path, index)
        self.write_run()
        admitted = self.admitted()
        admitted["registry"]["top"] = index["digest"]
        self.refused(admitted, "not an image manifest")

    def test_an_archive_changed_after_admission_is_refused(self):
        admitted = self.admitted()
        registry_archive(self.registry_path, "3" * 40)
        self.refused(admitted, "archive is sha256:")

    def test_unstaging_removes_only_the_run_owned_copies(self):
        admitted = self.admitted()
        images.stage(admitted, self.directory)
        images.unstage(self.directory)
        self.assertFalse((self.directory / "images").exists())
        self.assertTrue(self.registry_path.exists())


MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
ABSENT = object()


class FakeDocker:
    """The guest's Docker, answering each command as configured; records every call."""

    def __init__(
        self,
        top,
        *,
        revision,
        store=None,
        loaded=None,
        load_exit=0,
        image_id=None,
        selected_id=None,
        descriptor=None,
        architecture="amd64",
        label=None,
    ):
        self.calls = []
        self.top = top
        self.store = (
            store
            if store is not None
            else [["driver-type", "io.containerd.snapshotter.v1"]]
        )
        self.loaded = loaded if loaded is not None else "Loaded image ID: " + top
        self.load_exit = load_exit
        self.image_id = image_id or top
        self.selected_id = selected_id or top
        self.descriptor = (
            {"mediaType": MANIFEST_TYPE, "digest": top, "size": 512}
            if descriptor is None
            else descriptor
        )
        self.architecture = architecture
        self.label = label or revision

    def inspected(self):
        return [
            call[-1]
            for call in self.calls
            if call[:3] == ["docker", "image", "inspect"]
        ]

    def __call__(self, argv):
        self.calls.append(argv)
        joined = " ".join(argv)
        if joined.startswith("docker version"):
            return 0, "29.9.3 1.56\n", ""
        if joined.startswith("docker info"):
            return 0, json.dumps(self.store) + "\n", ""
        if joined.startswith("docker image load"):
            if self.load_exit:
                return self.load_exit, "", "unsupported platform selection\n"
            return 0, self.loaded + "\n", ""
        if joined.startswith("docker image inspect --platform"):
            image = {
                "Id": self.selected_id,
                "Os": "linux",
                "Architecture": self.architecture,
                "Config": {"Labels": {"org.opencontainers.image.revision": self.label}},
            }
            if self.descriptor is not ABSENT:
                image["Descriptor"] = self.descriptor
            return 0, json.dumps(image) + "\n", ""
        if joined.startswith("docker image inspect"):
            return 0, json.dumps({"Id": self.image_id, "RepoTags": []}) + "\n", ""
        raise AssertionError("unexpected command " + joined)


class GuestLoad(ImageFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.guest = self.root / "guest"
        (self.guest / "images").mkdir(parents=True)
        (self.guest / "logs").mkdir()
        self.spec_path = self.spec({"registry": self.registry_entry()})
        self.spec_sha256 = digest(self.spec_path.read_bytes())

    def load(self, docker, *, spec_sha256=None, archive=None):
        out = self.guest / "images/registry.json"
        log = self.guest / "logs/registry.json"
        stdout = io.StringIO()
        code = image_load.main(
            [
                str(self.spec_path),
                spec_sha256 or self.spec_sha256,
                "registry",
                str(archive or self.registry_path),
                str(out),
                str(log),
            ],
            docker=docker,
            out=stdout,
        )
        return code, out, json.loads(log.read_text()), json.loads(stdout.getvalue())

    def test_the_loaded_image_is_proved_by_its_immutable_digest_platform_and_revision(
        self,
    ):
        docker = FakeDocker(self.registry["manifest"], revision=REGISTRY_REVISION)
        code, out, log, printed = self.load(docker)
        self.assertEqual(code, 0, log)
        record = json.loads(out.read_text())
        self.assertEqual(record, log)
        self.assertEqual(record, printed)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o444")
        self.assertEqual(record["id"], self.registry["manifest"])
        self.assertEqual(record["platform_id"], self.registry["manifest"])
        self.assertEqual(record["descriptor"]["digest"], self.registry["manifest"])
        self.assertEqual(record["loaded"], self.registry["manifest"])
        self.assertEqual(record["os"], "linux")
        self.assertEqual(record["architecture"], "amd64")
        self.assertEqual(record["revision"], REGISTRY_REVISION)
        self.assertEqual(
            record["archive_sha256"], digest(self.registry_path.read_bytes())
        )
        self.assertEqual(record["spec_sha256"], self.spec_sha256)
        self.assertEqual(record["docker"]["version"], "29.9.3 1.56")
        self.assertIn(
            [
                "docker",
                "image",
                "load",
                "--platform",
                "linux/amd64",
                "--input",
                str(self.registry_path),
            ],
            docker.calls,
        )
        # Nothing is pulled: load and inspect are the only image commands.
        self.assertFalse(any("pull" in call for call in docker.calls))

    def test_every_readback_names_the_admitted_digest_never_the_loaders_reference(self):
        docker = FakeDocker(
            self.registry["manifest"],
            revision=REGISTRY_REVISION,
            loaded="Loaded image: arbitrary:tag",
        )
        code, _, log, _ = self.load(docker)
        self.assertEqual(code, 0, log)
        self.assertEqual(log["loaded"], "arbitrary:tag")
        self.assertEqual(docker.inspected(), [self.registry["manifest"]] * 2)

    def test_another_spec_or_archive_loads_nothing(self):
        other = self.root / "other.tar"
        other.write_bytes(b"not the archive")
        for kwargs, reason in (
            ({"spec_sha256": "sha256:" + "0" * 64}, "spec is"),
            ({"archive": other}, "archive is"),
        ):
            with self.subTest(reason=reason):
                docker = FakeDocker(
                    self.registry["manifest"], revision=REGISTRY_REVISION
                )
                code, out, log, _ = self.load(docker, **kwargs)
                self.assertEqual(code, 1)
                self.assertIn(reason, log["error"])
                self.assertFalse(out.exists())
                self.assertEqual(docker.calls, [])

    def test_a_failed_precondition_load_or_readback_refuses_before_any_step(self):
        top = self.registry["manifest"]
        other = "sha256:" + "4" * 64
        for docker, reason in (
            (
                FakeDocker(
                    top,
                    revision=REGISTRY_REVISION,
                    store=[["Backing Filesystem", "extfs"]],
                ),
                "containerd",
            ),
            (
                FakeDocker(top, revision=REGISTRY_REVISION, load_exit=1),
                "unsupported platform selection",
            ),
            (
                FakeDocker(
                    top,
                    revision=REGISTRY_REVISION,
                    loaded="Loaded image: a:1\nLoaded image: b:2",
                ),
                "exactly one",
            ),
            (
                FakeDocker(top, revision=REGISTRY_REVISION, image_id=other),
                "immutable id",
            ),
            # The platform-selected image contradicting the admitted manifest.
            (
                FakeDocker(top, revision=REGISTRY_REVISION, selected_id=other),
                "platform-selected image is",
            ),
            (
                FakeDocker(
                    top,
                    revision=REGISTRY_REVISION,
                    descriptor={"mediaType": MANIFEST_TYPE, "digest": other, "size": 1},
                ),
                "platform-selected descriptor",
            ),
            (
                FakeDocker(
                    top,
                    revision=REGISTRY_REVISION,
                    descriptor={
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "digest": top,
                        "size": 1,
                    },
                ),
                "platform-selected descriptor",
            ),
            # An engine that cannot show the selected descriptor is not this venue.
            (
                FakeDocker(top, revision=REGISTRY_REVISION, descriptor=ABSENT),
                "shows no platform-selected descriptor",
            ),
            (
                FakeDocker(top, revision=REGISTRY_REVISION, architecture="arm64"),
                "arm64",
            ),
            (FakeDocker(top, revision=REGISTRY_REVISION, label="5" * 40), "revision"),
        ):
            with self.subTest(reason=reason):
                code, out, log, printed = self.load(docker)
                self.assertEqual(code, 1, log)
                self.assertIn(reason, log["error"])
                self.assertEqual(log, printed)
                self.assertFalse(out.exists())
        # A store that is not containerd's never reaches the load.
        docker = FakeDocker(top, revision=REGISTRY_REVISION, store=[])
        self.load(docker)
        self.assertFalse(
            any(call[:3] == ["docker", "image", "load"] for call in docker.calls)
        )


class ImageTransport(PrepareTransport):
    """The base prepare's guest, recording uploads; the named image's load fails."""

    def __init__(self, failing=None):
        super().__init__()
        self.copies = []
        self.failing = failing

    def copy(self, source, target, *, timeout, download=False):
        self.copies.append((str(source), str(target)))

    def run(self, command, *, timeout, check):
        if (
            self.failing
            and "image_load.py" in command
            and f" {self.failing} " in command
        ):
            self.commands.append(command)
            return SimpleNamespace(
                returncode=1, stdout='{"error": "load failed"}\n', stderr=""
            )
        return super().run(command, timeout=timeout, check=check)


class GuestPreparation(unittest.TestCase):
    """Root uploads and loads each staged image in prepare, before the launch can run."""

    def prepared(self, admitted, failing=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        for name in (
            "source.json",
            "ledger-before.tsv",
            "ledger-logs-before.tar.gz",
            "source.bundle",
        ):
            (directory / name).write_text(name)
        executor = ServersExecutor(
            {
                "ledger": "/var/lib/gate/ledger.tsv",
                "owner": "fixture",
                "manifest": {"observed": {}},
            },
            directory,
            {
                "sha": "b" * 40,
                "bundle": str(directory / "source.bundle"),
                "frozen_main": "b" * 40,
            },
            "python3 servers_run.py",
            None,
            servers={
                "root": False,
                "spec_bytes": b"{}",
                "spec_sha256": "sha256:" + "6" * 64,
                "bundles": {},
                "images": admitted,
            },
        )
        executor.transport = ImageTransport(failing)
        (directory / "launch.sh").write_text(executor.launch_program())
        self.directory = directory
        executor.prepare({}, 600)
        return executor.transport

    def admitted(self):
        return {"registry": {"staged": "/runs/vm-x/images/registry.oci.tar"}}

    def test_both_staged_images_are_uploaded_and_loaded_by_root(self):
        transport = self.prepared(
            {
                "registry": {"staged": "/runs/vm-x/images/registry.oci.tar"},
                "cloud": {"staged": "/runs/vm-x/images/cloud.oci.tar"},
            }
        )
        for name in ("registry", "cloud"):
            self.assertIn(
                (
                    f"/runs/vm-x/images/{name}.oci.tar",
                    f"/opt/vm-gate/images/{name}.oci.tar",
                ),
                transport.copies,
            )
            self.assertTrue(
                any(
                    f" {name} /opt/vm-gate/images/{name}.oci.tar" in c
                    for c in transport.commands
                    if "image_load.py" in c
                )
            )

    def test_each_staged_image_is_uploaded_read_only_and_loaded_by_root_after_the_spec(
        self,
    ):
        transport = self.prepared(self.admitted())
        for name in ("registry",):
            target = f"/opt/vm-gate/images/{name}.oci.tar"
            self.assertIn(
                (f"/runs/vm-x/images/{name}.oci.tar", target), transport.copies
            )
            self.assertIn(
                f"chown root:root {target} && chmod 0444 {target}", transport.commands
            )
        loads = [
            i for i, c in enumerate(transport.commands) if "vm_gate/image_load.py" in c
        ]
        self.assertEqual(len(loads), 1)
        spec = next(
            i
            for i, c in enumerate(transport.commands)
            if c.startswith("chown") and "servers-spec.json" in c
        )
        self.assertTrue(all(i > spec for i in loads))
        load = transport.commands[loads[0]]
        self.assertIn("HOME=/root", load)
        self.assertIn(
            "image_load.py /opt/vm-gate/servers-spec.json sha256:"
            + "6" * 64
            + " registry /opt/vm-gate/images/registry.oci.tar"
            " /opt/vm-gate/images/registry.json /var/log/vm-gate/images/registry.json",
            load,
        )
        self.assertNotIn("runuser", load)

    def test_a_spec_without_images_uploads_and_loads_none(self):
        transport = self.prepared({})
        text = "\n".join(transport.commands)
        self.assertNotIn("/opt/vm-gate/images", text)
        self.assertNotIn("image_load", text)
        self.assertFalse(any("images" in target for _, target in transport.copies))

    def test_a_failed_load_ends_preparation_with_its_record_kept(self):
        with self.assertRaisesRegex(Infrastructure, "image-registry"):
            self.prepared(self.admitted(), failing="registry")
        self.assertIn(
            "load failed", (self.directory / "image-registry.stdout").read_text()
        )


class CloudAdmission(ImageFixture, unittest.TestCase):
    """The Cloud release export: an approved index, bound to its run like the registry."""

    def cloud_entry(self, **changes):
        return self.cloud.entry(**changes)

    def refused(self, reason, approved_cloud=None, **changes):
        with self.assertRaisesRegex(Refused, reason):
            self.admit(
                {"cloud": self.cloud_entry(**changes)}, approved_cloud=approved_cloud
            )

    def test_the_approved_release_export_is_admitted_from_its_runs_own_evidence(self):
        cloud = self.admit({"cloud": self.cloud_entry()})["images"]["cloud"]
        self.assertEqual(cloud["top"], self.cloud.image["index"])
        self.assertEqual(Path(cloud["archive"]), self.cloud.archive)

    def test_both_images_are_admitted_together(self):
        admitted = self.admit(
            {"registry": self.registry_entry(), "cloud": self.cloud_entry()}
        )["images"]
        self.assertEqual(set(admitted), {"registry", "cloud"})

    def test_an_index_the_operator_did_not_approve_is_refused(self):
        self.refused("not one the operator approved", approved_cloud=[])
        self.refused(
            "not one the operator approved", approved_cloud=["sha256:" + "5" * 64]
        )

    def test_the_index_is_a_full_digest(self):
        for value in ("sha256:abc", self.cloud.image["index"][7:], None):
            with self.subTest(value=value):
                self.refused("index is a full sha256", index=value)

    def test_the_run_is_judged_by_the_launchers_records(self):
        for kwargs, reason in (
            ({"summary": {"exit": 1}}, "image cloud: run .* is not completed"),
            (
                {"result": {"steps.2.verdict": "failed"}},
                "image cloud: run .* did not pass",
            ),
            (
                {"qualifying": {"sources.cloud.commit": "8" * 40}},
                "image cloud: the run's cloud is",
            ),
            ({"receipt": {"exit": 1}}, "image cloud: the receipt disagrees"),
        ):
            with self.subTest(kwargs=kwargs):
                self.cloud.write(**kwargs)
                self.refused(reason)
        self.cloud.write()
        self.refused("image cloud: the run has no step", step="export")
        self.refused("image cloud: step .* kept no", artifact="cloud-image/other.tar")

    def test_no_link_on_the_way_to_the_export_is_followed(self):
        copy_of_export = self.root / "cloud-copy.tar"
        shutil.copyfile(self.cloud.archive, copy_of_export)
        self.cloud.archive.unlink()
        self.cloud.archive.symlink_to(copy_of_export)
        self.refused("image cloud: .* is a symbolic link")


class CloudStaging(ImageFixture, unittest.TestCase):
    """Staging reads the whole index graph and selects the one linux/amd64 member."""

    def setUp(self):
        super().setUp()
        self.directory = self.root / "state/runs/vm-staging"
        self.directory.mkdir(parents=True)

    def admitted(self, **changes):
        return self.admit({"cloud": self.cloud.entry(**changes)})["images"]

    def refused(self, admitted, reason):
        with self.assertRaisesRegex(Refused, reason):
            images.stage(admitted, self.directory)
        self.assertFalse((self.directory / "images").exists())

    def rewrite(self, members):
        """The export rewritten with an index of these members, its run records kept in step."""
        layout = self.cloud.image["layout"]
        index = cloud_index(layout, members)
        layout.write(self.cloud.archive, index)
        self.cloud.image = {**self.cloud.image, "index": index["digest"]}
        self.approved_cloud = [index["digest"]]
        self.cloud.write()

    def test_staging_reads_every_reachable_blob_and_records_the_selection(self):
        admitted = self.admitted()
        records = images.stage(admitted, self.directory)
        cloud = records["cloud"]
        self.assertEqual(
            {
                k: cloud[k]
                for k in ("index", "manifest", "config", "platform", "revision")
            },
            {
                "index": self.cloud.image["index"],
                "manifest": self.cloud.image["manifest"],
                "config": self.cloud.image["config"],
                "platform": "linux/amd64",
                "revision": CLOUD_REVISION,
            },
        )
        # The index, then for each of two platforms and two attestations a
        # manifest, its config and its layer.
        self.assertEqual(cloud["graph"]["descriptors"], 1 + 4 * 3)
        self.assertEqual(
            Path(admitted["cloud"]["staged"]).read_bytes(),
            self.cloud.archive.read_bytes(),
        )

    def test_a_layout_naming_a_manifest_rather_than_the_index_is_refused(self):
        layout = self.cloud.image["layout"]
        amd64 = self.cloud.image["members"][0]
        layout.write(
            self.cloud.archive, {k: amd64[k] for k in ("mediaType", "digest", "size")}
        )
        self.cloud.write()
        admitted = self.admitted()
        admitted["cloud"]["top"] = amd64["digest"]
        admitted["cloud"]["index"] = amd64["digest"]
        self.refused(admitted, "not an image index")

    def test_the_layout_must_name_exactly_the_admitted_index(self):
        admitted = self.admitted()
        admitted["cloud"]["top"] = admitted["cloud"]["index"] = "sha256:" + "3" * 64
        self.refused(admitted, "layout names")

    def test_the_selected_member_must_be_the_one_linux_amd64_manifest(self):
        amd64, arm64, *attestations = self.cloud.image["members"]
        for members, reason in (
            ([arm64, *attestations], "no linux/amd64"),
            ([amd64, {**amd64}, arm64], "2 linux/amd64"),
            (
                [
                    {
                        **amd64,
                        "platform": {
                            "os": "linux",
                            "architecture": "amd64",
                            "variant": "v3",
                        },
                    },
                    arm64,
                ],
                "no linux/amd64",
            ),
        ):
            with self.subTest(reason=reason):
                self.rewrite(members)
                self.refused(self.admitted(), reason)

    def test_a_selection_other_than_the_admitted_manifest_config_or_revision_is_refused(
        self,
    ):
        arm64 = self.cloud.image["members"][1]
        for changes, reason in (
            ({"manifest": arm64["digest"]}, "linux/amd64 manifest is"),
            ({"config": "sha256:" + "3" * 64}, "config is"),
            ({"revision": "3" * 40}, "revision"),
        ):
            with self.subTest(changes=changes):
                admitted = self.admitted()
                admitted["cloud"].update(changes)
                self.refused(admitted, reason)

    def test_a_tampered_blob_of_another_platform_is_refused(self):
        layout = self.cloud.image["layout"]
        layer = next(
            d for d, data in layout.blobs.items() if data.startswith(b"layer arm64")
        )
        layout.blobs[layer] = b"layer arm64 tampered"
        layout.write(
            self.cloud.archive,
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": self.cloud.image["index"],
                "size": len(layout.blobs[self.cloud.image["index"]]),
            },
        )
        self.cloud.write()
        self.refused(self.admitted(), "blob " + layer)


class CloudGuestLoad(ImageFixture, unittest.TestCase):
    """The guest proves the index by its immutable id and the amd64 member by its selection."""

    def setUp(self):
        super().setUp()
        self.guest = self.root / "guest"
        (self.guest / "images").mkdir(parents=True)
        (self.guest / "logs").mkdir()
        self.spec_path = self.spec({"cloud": self.cloud.entry()})
        self.spec_sha256 = digest(self.spec_path.read_bytes())

    def load(self, docker):
        out = self.guest / "images/cloud.json"
        log = self.guest / "logs/cloud.json"
        stdout = io.StringIO()
        code = image_load.main(
            [
                str(self.spec_path),
                self.spec_sha256,
                "cloud",
                str(self.cloud.archive),
                str(out),
                str(log),
            ],
            docker=docker,
            out=stdout,
        )
        return code, out, json.loads(log.read_text())

    def docker(self, **changes):
        manifest = self.cloud.image["manifest"]
        settings = {
            "revision": CLOUD_REVISION,
            "selected_id": manifest,
            "descriptor": {"mediaType": MANIFEST_TYPE, "digest": manifest, "size": 512},
        }
        settings.update(changes)
        return FakeDocker(self.cloud.image["index"], **settings)

    def test_the_index_and_its_selected_amd64_manifest_are_proved(self):
        docker = self.docker()
        code, out, log = self.load(docker)
        self.assertEqual(code, 0, log)
        self.assertEqual(log["top"], self.cloud.image["index"])
        self.assertEqual(log["id"], self.cloud.image["index"])
        self.assertEqual(log["platform_id"], self.cloud.image["manifest"])
        self.assertEqual(log["descriptor"]["digest"], self.cloud.image["manifest"])
        self.assertEqual(log["revision"], CLOUD_REVISION)
        self.assertEqual(docker.inspected(), [self.cloud.image["index"]] * 2)
        self.assertFalse(any("pull" in call for call in docker.calls))

    def test_a_selection_that_is_not_the_admitted_member_loads_nothing_usable(self):
        index = self.cloud.image["index"]
        arm64 = self.cloud.image["members"][1]["digest"]
        for changes, reason in (
            ({"selected_id": index}, "platform-selected image is"),
            ({"selected_id": arm64}, "platform-selected image is"),
            (
                {
                    "descriptor": {
                        "mediaType": MANIFEST_TYPE,
                        "digest": arm64,
                        "size": 1,
                    }
                },
                "platform-selected descriptor",
            ),
            ({"image_id": self.cloud.image["manifest"]}, "immutable id"),
        ):
            with self.subTest(changes=changes):
                code, out, log = self.load(self.docker(**changes))
                self.assertEqual(code, 1, log)
                self.assertIn(reason, log["error"])
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
