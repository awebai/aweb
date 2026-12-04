"""A servers spec's images: the released Cloud index and the one qualified registry export.

Admission binds each to its source before any machine exists; staging freezes
a run-owned copy and reads back its whole descriptor graph; the guest loads the
copy for linux/amd64 and proves the loaded image's immutable identity before a
step runs.
"""

import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from oci_fixture import Layout, cloud_archive, digest, registry_archive
from test_release import commit
from test_source import git
from vm_gate import image_load, images, servers
from vm_gate.errors import Infrastructure, Refused
from vm_gate.servers import ServersExecutor
from test_servers_root import PrepareTransport

CLOUD_REVISION = "2" * 40
REGISTRY_REVISION = "9" * 40
RUN = "vm-" + "1" * 32
QUALIFYING_SPEC = "sha256:" + "7" * 64
ARTIFACT = "b7/export/awid.oci.tar"


class ImageFixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        origin = self.root / "servers-origin"
        origin.mkdir()
        git(origin, "init", "-b", "main")
        git(origin, "config", "user.email", "fixture@example.invalid")
        git(origin, "config", "user.name", "Fixture")
        self.servers_sha = commit(origin, "journey")
        self.bundle = self.root / "servers.bundle"
        git(origin, "bundle", "create", str(self.bundle), "main")
        self.state_root = self.root / "state"
        retained = self.root / "retained"
        retained.mkdir()
        self.cloud_path = retained / "cloud-oci.tar"
        self.cloud = cloud_archive(self.cloud_path, CLOUD_REVISION)
        self.evidence = self.state_root / "runs" / RUN / "evidence"
        self.registry_path = (
            self.evidence / "var/log/vm-gate/servers/artifacts/export" / ARTIFACT
        )
        self.registry_path.parent.mkdir(parents=True)
        self.registry = registry_archive(self.registry_path, REGISTRY_REVISION)
        self.receipt_path = self.root / "receipts/b7.json"
        self.receipt_path.parent.mkdir()
        self.write_receipt()

    def write_receipt(self, **changes):
        archive = digest(self.registry_path.read_bytes())
        receipt = {
            "project": "servers",
            "run_id": RUN,
            "spec_sha256": QUALIFYING_SPEC,
            "exit": 0,
            "result_error": None,
            "evidence": str(self.evidence),
            "sources": {
                "servers": {"commit": "f" * 40},
                "aweb": {"commit": REGISTRY_REVISION},
            },
            "result": {
                "spec_sha256": QUALIFYING_SPEC,
                "sources": {
                    "servers": {"guest_commit": "f" * 40, "error": None},
                    "aweb": {"guest_commit": REGISTRY_REVISION, "error": None},
                },
                "registry": {"removed": True},
                "steps": [
                    {"name": "build", "verdict": "passed", "artifacts": {}},
                    {"name": "qualify", "verdict": "passed", "artifacts": {}},
                    {
                        "name": "export",
                        "verdict": "passed",
                        "artifacts": {ARTIFACT: archive},
                    },
                ],
                "error": None,
            },
        }
        for path, value in changes.items():
            *parents, last = path.split(".")
            node = receipt
            for key in parents:
                node = node[int(key)] if isinstance(node, list) else node[key]
            node[last] = value
        self.receipt_path.write_text(json.dumps(receipt))

    def cloud_entry(self, **changes):
        entry = {
            "index": "ghcr.io/awebai/awebai-org@" + self.cloud["index"],
            "manifest": self.cloud["manifest"],
            "config": self.cloud["config"],
            "platform": "linux/amd64",
            "revision": CLOUD_REVISION,
            "archive": str(self.cloud_path),
            "archive_sha256": digest(self.cloud_path.read_bytes()),
        }
        entry.update(changes)
        return entry

    def registry_entry(self, **changes):
        entry = {
            "receipt": str(self.receipt_path),
            "receipt_sha256": digest(self.receipt_path.read_bytes()),
            "run_id": RUN,
            "spec_sha256": QUALIFYING_SPEC,
            "source": "aweb",
            "step": "export",
            "artifact": ARTIFACT,
            "archive_sha256": digest(self.registry_path.read_bytes()),
            "manifest": self.registry["manifest"],
            "config": self.registry["config"],
            "platform": "linux/amd64",
            "revision": REGISTRY_REVISION,
        }
        entry.update(changes)
        return entry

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

    def admit(self, images=None, state_root="default"):
        return servers.admit(
            self.spec(images),
            self.bundle,
            self.servers_sha,
            (),
            self.state_root if state_root == "default" else state_root,
        )


class Admission(ImageFixture, unittest.TestCase):
    def test_a_spec_without_images_admits_as_it_did(self):
        admitted = self.admit()
        self.assertEqual(admitted["images"], {})
        self.assertEqual(set(admitted["sources"]), {"servers"})

    def test_the_released_index_and_the_qualified_export_are_admitted_with_their_sources(
        self,
    ):
        admitted = self.admit(
            {"cloud": self.cloud_entry(), "registry": self.registry_entry()}
        )
        cloud, registry = admitted["images"]["cloud"], admitted["images"]["registry"]
        self.assertEqual(cloud["top"], self.cloud["index"])
        self.assertEqual(Path(cloud["archive"]), self.cloud_path)
        # The registry archive is found through its run's own evidence, never named.
        self.assertEqual(registry["top"], self.registry["manifest"])
        self.assertEqual(Path(registry["archive"]), self.registry_path.resolve())

    def test_only_cloud_and_registry_with_exactly_their_fields_are_admitted(self):
        cloud = self.cloud_entry()
        missing = dict(cloud)
        del missing["revision"]
        for value, reason in (
            ({}, "names cloud, registry or both"),
            ([], "names cloud, registry or both"),
            ({"tasks": cloud}, "unknown images: tasks"),
            ({"cloud": {**cloud, "tag": "latest"}}, "unknown fields: tag"),
            ({"cloud": missing}, "missing fields: revision"),
            ({"cloud": "ghcr.io/x"}, "image cloud is an object"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(Refused, reason):
                    self.admit(value)

    def test_each_image_is_linux_amd64_named_by_full_digests_and_its_commit(self):
        for changes, reason in (
            ({"platform": "linux/arm64"}, "linux/amd64"),
            ({"manifest": "sha256:abc"}, "manifest"),
            ({"config": self.cloud["config"][:20]}, "config"),
            ({"archive_sha256": "0" * 64}, "archive_sha256"),
            ({"revision": "2" * 12}, "revision"),
            ({"index": "ghcr.io/awebai/awebai-org:0.1.0"}, "repository>@sha256"),
            ({"archive": "relative/cloud-oci.tar"}, "absolute"),
            ({"archive": str(self.root / "absent.tar")}, "no archive"),
        ):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(Refused, reason):
                    self.admit({"cloud": self.cloud_entry(**changes)})

    def test_the_registry_archive_is_only_its_qualifying_runs_export(self):
        outside = self.root / "elsewhere/evidence"
        archive = digest(self.registry_path.read_bytes())
        for receipt, entry, reason in (
            ({}, {"receipt_sha256": "sha256:" + "0" * 64}, "receipt is sha256:"),
            ({"run_id": "vm-" + "2" * 32}, {}, "run"),
            ({"spec_sha256": "sha256:" + "8" * 64}, {}, "spec"),
            ({"exit": 1}, {}, "did not pass"),
            ({"result_error": "the runner failed"}, {}, "did not pass"),
            ({"result.steps.1.verdict": "failed"}, {}, "did not pass"),
            ({"result.registry.removed": False}, {}, "did not pass"),
            ({"project": "aweb"}, {}, "servers run"),
            (
                {f"result.steps.2.artifacts": {ARTIFACT: "sha256:" + "0" * 64}},
                {},
                "kept",
            ),
            ({}, {"step": "qualify"}, "kept"),
            ({}, {"step": "deploy"}, "no step deploy"),
            (
                {
                    "sources.aweb.commit": "8" * 40,
                    "result.sources.aweb.guest_commit": "8" * 40,
                },
                {},
                "aweb is",
            ),
            ({}, {"source": "tasks"}, "no source tasks"),
            ({"evidence": str(outside)}, {}, "custody"),
            (
                {
                    "result.steps.2.artifacts": {
                        "../../../../../../../../retained/cloud-oci.tar": archive
                    }
                },
                {"artifact": "../../../../../../../../retained/cloud-oci.tar"},
                "inside",
            ),
            (
                {"result.steps.2.artifacts": {"/etc/passwd": archive}},
                {"artifact": "/etc/passwd"},
                "inside",
            ),
        ):
            with self.subTest(receipt=receipt, entry=entry):
                self.write_receipt(**receipt)
                with self.assertRaisesRegex(Refused, reason):
                    self.admit({"registry": self.registry_entry(**entry)})
        self.write_receipt()
        with self.assertRaisesRegex(Refused, "state_root"):
            self.admit({"registry": self.registry_entry()}, state_root=None)

    def test_ordinary_step_admission_is_unchanged_by_images(self):
        path = self.spec({"cloud": self.cloud_entry()})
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

    def admitted(self, **images):
        return self.admit(
            images or {"cloud": self.cloud_entry(), "registry": self.registry_entry()}
        )["images"]

    def test_staging_freezes_a_run_owned_copy_and_reads_back_its_whole_graph(self):
        admitted = self.admitted()
        records = images.stage(admitted, self.directory)
        cloud, registry = records["cloud"], records["registry"]
        for name, original in (
            ("cloud", self.cloud_path),
            ("registry", self.registry_path),
        ):
            staged = Path(admitted[name]["staged"])
            self.assertEqual(staged.parent, self.directory / "images")
            self.assertEqual(staged.read_bytes(), original.read_bytes())
            self.assertEqual(
                records[name]["archive_sha256"], digest(original.read_bytes())
            )
        self.assertEqual(
            {
                k: cloud[k]
                for k in ("index", "manifest", "config", "platform", "revision")
            },
            {
                "index": self.cloud["index"],
                "manifest": self.cloud["manifest"],
                "config": self.cloud["config"],
                "platform": "linux/amd64",
                "revision": CLOUD_REVISION,
            },
        )
        # arm64 and the attestation are the index's own content, read and kept apart.
        self.assertEqual(len(cloud["graph"]["other_manifests"]), 2)
        self.assertEqual(cloud["graph"]["descriptors"], len(self.cloud["layout"].blobs))
        self.assertIsNone(registry["index"])
        self.assertEqual(registry["manifest"], self.registry["manifest"])
        self.assertEqual(
            {k: registry[k] for k in ("run_id", "receipt_sha256", "spec_sha256")},
            {
                "run_id": RUN,
                "receipt_sha256": digest(self.receipt_path.read_bytes()),
                "spec_sha256": QUALIFYING_SPEC,
            },
        )
        self.assertEqual(registry["graph"]["descriptors"], 3)

    def refused(self, admitted, reason):
        with self.assertRaisesRegex(Refused, reason):
            images.stage(admitted, self.directory)
        self.assertFalse((self.directory / "images").exists())

    def test_a_wrong_member_config_or_revision_is_refused_and_leaves_no_copy(self):
        arm = [
            d
            for d, data in self.cloud["layout"].blobs.items()
            if b'"arm64"' in data and b'"config"' in data and b"layers" not in data
        ]
        for changes, reason in (
            ({"manifest": self.registry["manifest"]}, "linux/amd64 member is"),
            ({"config": arm[0]}, "config is"),
            ({"revision": "3" * 40}, "revision"),
        ):
            with self.subTest(changes=changes):
                self.refused(self.admitted(cloud=self.cloud_entry(**changes)), reason)

    def test_an_index_without_one_amd64_member_is_refused(self):
        self.cloud = cloud_archive(self.cloud_path, CLOUD_REVISION, amd64=False)
        self.refused(self.admitted(cloud=self.cloud_entry()), "no single linux/amd64")

    def test_a_registry_export_for_another_platform_is_refused(self):
        self.registry = registry_archive(self.registry_path, REGISTRY_REVISION, "arm64")
        self.write_receipt()
        self.refused(self.admitted(registry=self.registry_entry()), "arm64")

    def test_a_blob_that_is_not_its_digest_is_refused(self):
        layout = self.cloud["layout"]
        layer = next(
            d for d, data in layout.blobs.items() if data.startswith(b"layer arm64")
        )
        layout.blobs[layer] = b"layer arm64 tampered"
        layout.write(
            self.cloud_path,
            {
                "digest": self.cloud["index"],
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "size": len(layout.blobs[self.cloud["index"]]),
            },
        )
        self.refused(self.admitted(cloud=self.cloud_entry()), "blob " + layer)

    def test_an_archive_whose_layout_names_another_image_is_refused(self):
        layout = self.cloud["layout"]
        layout.write(
            self.cloud_path,
            {
                "digest": self.cloud["manifest"],
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": len(layout.blobs[self.cloud["manifest"]]),
            },
        )
        self.refused(self.admitted(cloud=self.cloud_entry()), "names")

    def test_an_archive_changed_after_admission_is_refused(self):
        admitted = self.admitted()
        cloud_archive(self.cloud_path, CLOUD_REVISION, amd64=False)
        self.refused(admitted, "archive is sha256:")

    def test_unstaging_removes_only_the_run_owned_copies(self):
        admitted = self.admitted()
        images.stage(admitted, self.directory)
        images.unstage(self.directory)
        self.assertFalse((self.directory / "images").exists())
        self.assertTrue(self.cloud_path.exists())
        self.assertTrue(self.registry_path.exists())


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
        self.architecture = architecture
        self.label = label or revision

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
            return (
                0,
                json.dumps(
                    {
                        "Id": self.image_id,
                        "Os": "linux",
                        "Architecture": self.architecture,
                        "Config": {
                            "Labels": {"org.opencontainers.image.revision": self.label}
                        },
                    }
                )
                + "\n",
                "",
            )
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

    def test_the_loaded_image_is_proved_by_its_immutable_id_platform_and_revision(self):
        docker = FakeDocker(self.registry["manifest"], revision=REGISTRY_REVISION)
        code, out, log, printed = self.load(docker)
        self.assertEqual(code, 0, log)
        record = json.loads(out.read_text())
        self.assertEqual(record, log)
        self.assertEqual(record, printed)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o444")
        self.assertEqual(record["id"], self.registry["manifest"])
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
                FakeDocker(
                    top, revision=REGISTRY_REVISION, image_id="sha256:" + "4" * 64
                ),
                "immutable id",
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
        return {
            "cloud": {"staged": "/runs/vm-x/images/cloud.oci.tar"},
            "registry": {"staged": "/runs/vm-x/images/registry.oci.tar"},
        }

    def test_each_staged_image_is_uploaded_read_only_and_loaded_by_root_after_the_spec(
        self,
    ):
        transport = self.prepared(self.admitted())
        for name in ("cloud", "registry"):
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
        self.assertEqual(len(loads), 2)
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
            + " cloud /opt/vm-gate/images/cloud.oci.tar /opt/vm-gate/images/cloud.json"
            " /var/log/vm-gate/images/cloud.json",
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
        with self.assertRaisesRegex(Infrastructure, "image-cloud"):
            self.prepared(self.admitted(), failing="cloud")
        self.assertIn(
            "load failed", (self.directory / "image-cloud.stdout").read_text()
        )
        self.assertFalse((self.directory / "image-registry.exit").exists())


if __name__ == "__main__":
    unittest.main()
