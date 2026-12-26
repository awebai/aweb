"""An installed client pair carried into aweb-cloud's journeys guest, and the run's private channel.

Admission reads real files and real Git; the guest script runs in real bash with stub make, uv and docker;
the private channel's absence proof reads the real filesystem."""

import getpass
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vm_gate import private_channel, release
from vm_gate.errors import Infrastructure, Refused
from vm_gate.executor import Executor
from test_release import (
    STUB_DOCKER,
    STUB_MAKE,
    STUB_UV,
    CloudFixture,
    commit,
    journey_gate,
)
from test_source import git

ARCHIVE = b"the client archive\n"
INSTALLER = b"\x7fELF the installer\n"
EXECUTABLE = "4" * 64
SOURCE = "a" * 40
BUNDLE = "sha256-" + "d" * 64


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_pair(directory, **receipt_changes):
    """A pair directory as Bundle Entry stages it: the archive, the installer and their receipt."""
    directory.mkdir(parents=True, exist_ok=True)
    names = {
        "archive": "aweb-0.0.0-dev.aaaaaaaa-linux-amd64.tar.gz",
        "installer": "aweb-release-pair",
    }
    (directory / names["archive"]).write_bytes(ARCHIVE)
    (directory / names["installer"]).write_bytes(INSTALLER)
    receipt = {
        "version": "0.0.0-dev.aaaaaaaa",
        "target": "linux/amd64",
        "framework": {
            "source_revision": SOURCE,
            "source_tree": "e" * 40,
            "component_version": "1.32.0",
            "bundle_sha256": BUNDLE,
        },
        "executable_sha256": EXECUTABLE,
        "archive": names["archive"],
        "archive_sha256": digest(ARCHIVE),
        "installer": names["installer"],
        "installer_sha256": digest(INSTALLER),
    }
    receipt.update(receipt_changes)
    data = json.dumps(receipt, indent=2).encode()
    (directory / "build-receipt.json").write_bytes(data)
    return digest(data)


class InstalledPairRow(CloudFixture, unittest.TestCase):
    """The head's own scripts/gate.py says whether it takes an installed pair, and names its row."""

    def head(self, gate):
        (self.cloud / "scripts/gate.py").write_text(gate)
        git(self.cloud, "add", "scripts/gate.py")
        git(self.cloud, "commit", "--quiet", "-m", "gate")
        return git(self.cloud, "rev-parse", "HEAD")

    def test_a_head_that_names_no_row_takes_no_pair(self):
        head = self.head(journey_gate("1" * 40, "2" * 64))
        self.assertIsNone(release.installed_pair_row(self.cloud, head))

    def test_a_head_names_its_row(self):
        head = self.head(
            journey_gate("1" * 40, "2" * 64) + 'INSTALLED_PAIR_ROW = "hosted_accept"\n'
        )
        self.assertEqual(release.installed_pair_row(self.cloud, head), "hosted_accept")

    def test_a_row_the_launcher_cannot_read_is_refused(self):
        pins = journey_gate("1" * 40, "2" * 64)
        for name, line in (
            ("not a string", "INSTALLED_PAIR_ROW = 3\n"),
            ("not a stage name", 'INSTALLED_PAIR_ROW = "Hosted Accept"\n'),
            ("an existing stage", 'INSTALLED_PAIR_ROW = "journeys"\n'),
            ("computed", "INSTALLED_PAIR_ROW = row()\n"),
            ("bound twice", 'INSTALLED_PAIR_ROW = "a"\nINSTALLED_PAIR_ROW = "b"\n'),
            (
                "bound by import",
                'INSTALLED_PAIR_ROW = "a"\nfrom x import INSTALLED_PAIR_ROW\n',
            ),
        ):
            with self.subTest(name=name):
                head = self.head(pins + line)
                with self.assertRaises(Refused):
                    release.installed_pair_row(self.cloud, head)


class PairAdmission(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pair = Path(self.tmp.name) / "pair"

    def admit(self, receipt_sha256, platform="linux/amd64"):
        return release.admit_pair(self.pair, receipt_sha256, platform)

    def test_the_admitted_pair(self):
        pinned = write_pair(self.pair)
        admitted = self.admit(pinned)
        self.assertEqual(
            admitted["receipt"], {"name": "build-receipt.json", "sha256": pinned}
        )
        self.assertEqual(admitted["archive"]["sha256"], digest(ARCHIVE))
        self.assertEqual(
            admitted["installer"],
            {"name": "aweb-release-pair", "sha256": digest(INSTALLER)},
        )
        self.assertEqual(admitted["executable_sha256"], EXECUTABLE)
        self.assertEqual(admitted["target"], "linux/amd64")
        self.assertEqual(admitted["source_revision"], SOURCE)
        self.assertEqual(admitted["bundle"], BUNDLE)
        self.assertEqual(admitted["source_tree"], "e" * 40)
        self.assertEqual(admitted["version"], "0.0.0-dev.aaaaaaaa")

    def test_a_receipt_that_is_not_the_pinned_one(self):
        write_pair(self.pair)
        with self.assertRaisesRegex(Refused, "receipt"):
            self.admit("0" * 64)

    def test_receipt_facts_that_do_not_hold(self):
        for name, changes, says in (
            ("another platform", {"target": "linux/arm64"}, "linux/arm64"),
            ("an archive of other bytes", {"archive_sha256": "0" * 64}, "archive"),
            (
                "an installer of other bytes",
                {"installer_sha256": "0" * 64},
                "installer",
            ),
            (
                "an executable that is no digest",
                {"executable_sha256": "x"},
                "executable_sha256",
            ),
            ("a file name with a path", {"archive": "../aweb.tar.gz"}, "archive"),
            (
                "the installer named as the receipt",
                {"installer": "build-receipt.json"},
                "installer",
            ),
            (
                "a source that is no commit",
                {
                    "framework": {
                        "source_revision": "abc",
                        "bundle_sha256": BUNDLE,
                        "source_tree": "e" * 40,
                    }
                },
                "source_revision",
            ),
            (
                "a bundle that is no digest",
                {
                    "framework": {
                        "source_revision": SOURCE,
                        "bundle_sha256": "x",
                        "source_tree": "e" * 40,
                    }
                },
                "bundle_sha256",
            ),
            (
                "a framework tree that is no tree id",
                {
                    "framework": {
                        "source_revision": SOURCE,
                        "bundle_sha256": BUNDLE,
                        "source_tree": "x",
                    }
                },
                "source_tree",
            ),
        ):
            with self.subTest(name=name):
                shutil.rmtree(self.pair, ignore_errors=True)
                pinned = write_pair(self.pair, **changes)
                with self.assertRaisesRegex(Refused, says):
                    self.admit(pinned)

    def test_a_receipt_that_is_not_json(self):
        self.pair.mkdir()
        (self.pair / "build-receipt.json").write_bytes(b"not json")
        with self.assertRaisesRegex(Refused, "receipt"):
            self.admit(digest(b"not json"))

    def test_the_directory_holds_exactly_the_three_regular_files(self):
        for name, change in (
            (
                "a fourth file",
                lambda: (self.pair / "stage-receipt.json").write_text("{}"),
            ),
            ("a subdirectory", lambda: (self.pair / "source").mkdir()),
            (
                "the archive missing",
                lambda: (
                    self.pair / "aweb-0.0.0-dev.aaaaaaaa-linux-amd64.tar.gz"
                ).unlink(),
            ),
            (
                "the installer a symlink",
                lambda: (
                    (self.pair / "aweb-release-pair").unlink(),
                    (Path(self.tmp.name) / "real").write_bytes(INSTALLER),
                    (self.pair / "aweb-release-pair").symlink_to(
                        Path(self.tmp.name) / "real"
                    ),
                ),
            ),
        ):
            with self.subTest(name=name):
                shutil.rmtree(self.pair, ignore_errors=True)
                pinned = write_pair(self.pair)
                change()
                with self.assertRaises(Refused):
                    self.admit(pinned)

    def test_a_directory_that_is_a_symlink_or_missing(self):
        pinned = write_pair(Path(self.tmp.name) / "real-pair")
        self.pair.symlink_to(Path(self.tmp.name) / "real-pair")
        with self.assertRaises(Refused):
            self.admit(pinned)
        with self.assertRaises(Refused):
            release.admit_pair(Path(self.tmp.name) / "none", pinned, "linux/amd64")

    def test_a_pin_that_is_not_a_digest(self):
        write_pair(self.pair)
        with self.assertRaisesRegex(Refused, "64 lowercase hex"):
            self.admit("ABC")


def framework_commit(repo):
    """A commit in REPO with a framework/ directory: (commit, framework tree)."""
    (repo / "framework").mkdir(exist_ok=True)
    count = len(git(repo, "rev-list", "--all").split())
    (repo / "framework" / "package.json").write_text(
        f'{{"name": "framework", "n": {count}}}\n'
    )
    git(repo, "add", "framework/package.json")
    git(repo, "commit", "--quiet", "-m", "framework")
    return git(repo, "rev-parse", "HEAD"), git(repo, "rev-parse", "HEAD:framework")


class PairSourceBundle(CloudFixture, unittest.TestCase):
    """The pair's own source: one commit of the operator's aweb repository, bound to the receipt."""

    def test_the_receipts_commit_ships_as_one_ref(self):
        commit, tree = framework_commit(self.repo)
        out = self.root / "pair-source.bundle"
        digest = release.pair_source_bundle(
            self.repo, {"source_revision": commit, "source_tree": tree}, out
        )
        self.assertEqual(digest, hashlib.sha256(out.read_bytes()).hexdigest())
        heads = git(self.root, "bundle", "list-heads", str(out)).splitlines()
        self.assertEqual(heads, [f"{commit} refs/heads/pair-source"])
        # Self-contained: an empty repository with no alternates takes it whole.
        empty = self.root / "empty.git"
        git(self.root, "init", "--quiet", "--bare", str(empty))
        git(empty, "bundle", "verify", str(out))
        # The operator's own refs are untouched.
        self.assertEqual(
            git(
                self.repo,
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads/pair-source",
            ),
            "",
        )

    def test_a_commit_the_repository_lacks_or_another_framework_tree_is_refused(self):
        commit, tree = framework_commit(self.repo)
        for name, pair, says in (
            (
                "absent commit",
                {"source_revision": "1" * 40, "source_tree": tree},
                "1" * 40,
            ),
            (
                "another framework tree",
                {"source_revision": commit, "source_tree": "2" * 40},
                "framework tree",
            ),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(Refused, says):
                release.pair_source_bundle(
                    self.repo, pair, self.root / f"{name.replace(' ', '-')}.bundle"
                )

    def test_a_framework_that_is_a_file_is_refused(self):
        (self.repo / "framework").write_text("not a directory\n")
        git(self.repo, "add", "framework")
        git(self.repo, "commit", "--quiet", "-m", "framework file")
        commit = git(self.repo, "rev-parse", "HEAD")
        blob = git(self.repo, "rev-parse", "HEAD:framework")
        with self.assertRaisesRegex(Refused, "framework"):
            release.pair_source_bundle(
                self.repo,
                {"source_revision": commit, "source_tree": blob},
                self.root / "blob.bundle",
            )

    def test_a_commit_without_a_framework_is_refused(self):
        commit = git(self.repo, "rev-parse", "HEAD")
        with self.assertRaisesRegex(Refused, "framework"):
            release.pair_source_bundle(
                self.repo,
                {"source_revision": commit, "source_tree": "3" * 40},
                self.root / "none.bundle",
            )


@unittest.skipUnless(shutil.which("sha256sum"), "needs sha256sum")
class PairGuestScript(CloudFixture, unittest.TestCase):
    """The guest checks the uploaded pair and the private directory before Cloud's gate starts."""

    def setUp(self):
        super().setUp()
        self.remote = self.root / "opt"
        self.logs = self.root / "logs"
        self.home = self.root / "home"
        self.stubs = self.root / "stubs"
        self.record = self.root / "record"
        self.private = self.root / "run-private"
        for d in (self.remote, self.logs, self.home, self.stubs, self.record):
            d.mkdir()
        self.private.mkdir(mode=0o700)
        self.private.chmod(0o700)
        self.bundle = release.cloud_bundle(
            self.cloud,
            self.cloud_sha,
            self.remote / "cloud.bundle",
            main=self.cloud_main,
        )
        for name, text in (
            ("make", STUB_MAKE),
            ("uv", STUB_UV),
            ("docker", STUB_DOCKER),
        ):
            (self.stubs / name).write_text(text)
            (self.stubs / name).chmod(0o755)
        self.pair_dir = self.remote / "release-files/pair"
        commit, tree = framework_commit(self.repo)
        self.receipt_sha256 = write_pair(
            self.pair_dir,
            framework={
                "source_revision": commit,
                "source_tree": tree,
                "bundle_sha256": BUNDLE,
            },
        )
        self.admitted = release.admit_pair(
            self.pair_dir, self.receipt_sha256, "linux/amd64"
        )
        bundle = self.root / "pair-source.bundle"
        release.pair_source_bundle(self.repo, self.admitted, bundle)
        self.source_git = self.remote / "release-files/pair-source.git"
        git(self.root, "init", "--quiet", "--bare", str(self.source_git))
        git(
            self.source_git,
            "fetch",
            "--quiet",
            str(bundle),
            "refs/heads/pair-source:refs/heads/pair-source",
        )
        git(self.source_git, "symbolic-ref", "HEAD", "refs/heads/pair-source")
        self.commit = commit

    def run_script(self):
        script = release.guest_script(
            cloud_sha=self.cloud_sha,
            bundle_sha256=self.bundle,
            archive_sha256=None,
            image=None,
            member=None,
            lock_source_sha=None,
            remote=str(self.remote),
            logs=str(self.logs),
            home=str(self.home),
            cloud_target="gate",
            pair=self.admitted,
            private=str(self.private),
            private_owner=getpass.getuser(),
        )
        environment = {
            "PATH": f"{self.stubs}:{os.environ['PATH']}",
            "HOME": str(self.home),
            "STUB_RECORD": str(self.record),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "PYTHONPATH": str(Path(release.__file__).resolve().parents[1]),
        }
        return script, subprocess.run(
            ["bash", "-c", script], env=environment, capture_output=True, text=True
        )

    def gate_env(self):
        return dict(
            line.split("=", 1)
            for line in (self.record / "gate.env").read_text().splitlines()
            if "=" in line
        )

    def gate_ran(self):
        return (self.record / "gate.env").exists() or (
            self.record / "gate.args"
        ).exists()

    def test_the_gate_gets_the_checked_pair_and_the_private_directory(self):
        script, result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.gate_ran())
        self.assertLess(script.index("build-receipt.json"), script.index("make gate"))
        env = self.gate_env()
        self.assertEqual(env["AWEB_GATE_PAIR_DIR"], str(self.pair_dir))
        self.assertEqual(env["AWEB_GATE_PAIR_RECEIPT_SHA256"], self.receipt_sha256)
        self.assertEqual(env["AWEB_GATE_PAIR_EXECUTABLE_SHA256"], EXECUTABLE)
        self.assertEqual(env["AWEB_GATE_PRIVATE_DIR"], str(self.private))
        self.assertEqual(env["AWEB_GATE_PAIR_SOURCE_GIT"], str(self.source_git))
        self.assertEqual(env["AWEB_GATE_PAIR_SOURCE_COMMIT"], self.commit)

    def test_a_source_repository_at_another_commit_stops_before_the_gate(self):
        other = git(self.repo, "rev-parse", "HEAD~1")
        git(self.source_git, "update-ref", "refs/heads/pair-source", other)
        _, result = self.run_script()
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertFalse(self.gate_ran())

    def test_a_pair_changed_in_the_guest_stops_before_the_gate(self):
        for name in (
            "build-receipt.json",
            "aweb-release-pair",
            "aweb-0.0.0-dev.aaaaaaaa-linux-amd64.tar.gz",
        ):
            with self.subTest(name=name):
                original = (self.pair_dir / name).read_bytes()
                (self.pair_dir / name).write_bytes(original + b"changed")
                _, result = self.run_script()
                (self.pair_dir / name).write_bytes(original)
                self.assertEqual(result.returncode, 70, result.stderr)
                self.assertFalse(self.gate_ran())

    def test_a_private_directory_that_others_can_enter_stops_before_the_gate(self):
        self.private.chmod(0o750)
        _, result = self.run_script()
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertFalse(self.gate_ran())

    def test_a_missing_private_directory_stops_before_the_gate(self):
        self.private.rmdir()
        _, result = self.run_script()
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertFalse(self.gate_ran())

    def test_a_private_directory_of_another_owner_stops_before_the_gate(self):
        script = release.guest_script(
            cloud_sha=self.cloud_sha,
            bundle_sha256=self.bundle,
            archive_sha256=None,
            image=None,
            member=None,
            lock_source_sha=None,
            remote=str(self.remote),
            logs=str(self.logs),
            home=str(self.home),
            cloud_target="gate",
            pair=self.admitted,
            private=str(self.private),
            private_owner="nobody-else",
        )
        result = subprocess.run(
            ["bash", "-c", script],
            env={
                "PATH": f"{self.stubs}:{os.environ['PATH']}",
                "HOME": str(self.home),
                "STUB_RECORD": str(self.record),
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertFalse(self.gate_ran())

    def test_a_pair_without_a_private_directory_is_refused(self):
        with self.assertRaises(ValueError):
            release.guest_script(
                cloud_sha=self.cloud_sha,
                bundle_sha256=self.bundle,
                archive_sha256=None,
                image=None,
                member=None,
                lock_source_sha=None,
                cloud_target="gate",
                cloud=release.CLOUD_PROJECTS["aweb-cloud"],
                pair=self.admitted,
            )


class PairRowVerdict(unittest.TestCase):
    STAGES = ("tool-image", "checks", "storage", "image", "journeys")

    def verdicts(self, rows, pair_row="hosted_accept"):
        with tempfile.TemporaryDirectory() as tmp:
            sha = "c" * 40
            summary = Path(tmp) / "tmp" / f"aweb-cloud-gate-{sha}" / "summary.tsv"
            summary.parent.mkdir(parents=True)
            summary.write_text(
                "".join(
                    f"{stage}\t{result}\t{stage}.log\t1\n" for stage, result in rows
                )
            )
            return release.cloud_stage_verdicts(
                tmp,
                sha,
                release.CLOUD_PROJECTS["aweb-cloud"],
                journeys=True,
                pair_row=pair_row,
            )

    def test_the_pair_row_is_required(self):
        passed = [(stage, "PASSED") for stage in self.STAGES]
        self.assertEqual(self.verdicts(passed)["hosted_accept"], "MISSING")
        self.assertEqual(
            self.verdicts(passed + [("hosted_accept", "PASSED")])["hosted_accept"],
            "PASSED",
        )
        self.assertEqual(
            self.verdicts(passed + [("hosted_accept", "FAILED")])["hosted_accept"],
            "FAILED",
        )
        self.assertEqual(
            self.verdicts(
                passed + [("hosted_accept", "PASSED"), ("hosted_accept", "PASSED")]
            )["hosted_accept"],
            "REPEATED",
        )

    def test_without_a_pair_the_row_is_not_required(self):
        passed = [(stage, "PASSED") for stage in self.STAGES]
        self.assertNotIn("hosted_accept", self.verdicts(passed, pair_row=None))


class PrivateChannelRemoval(unittest.TestCase):
    """The proof reads the real filesystem: the stage leaves the directory empty; only an empty directory is
    removed, and only a definite 'no such file' afterwards is absence. Nothing inside is ever read."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.private = self.root / "private"

    def test_an_empty_directory_is_removed_and_proven_absent(self):
        self.private.mkdir(mode=0o700)
        self.assertEqual(
            private_channel.remove_empty(self.private),
            {"absent": True, "entries": 0, "removed": True, "error": None},
        )
        self.assertFalse(self.private.exists())

    def test_an_already_absent_directory_is_absent(self):
        self.assertEqual(
            private_channel.remove_empty(self.private),
            {"absent": True, "entries": None, "removed": False, "error": None},
        )

    def test_a_directory_the_stage_did_not_empty_is_kept_and_not_proven(self):
        self.private.mkdir(mode=0o700)
        (self.private / "token").write_text("secret")
        (self.private / "home").mkdir()
        result = private_channel.remove_empty(self.private)
        self.assertEqual(
            result, {"absent": False, "entries": 2, "removed": False, "error": None}
        )
        self.assertEqual((self.private / "token").read_text(), "secret")

    def test_a_file_or_a_link_in_its_place_is_not_proven(self):
        for name, make in (
            ("file", lambda p: p.write_text("x")),
            ("dangling link", lambda p: p.symlink_to(self.root / "nowhere")),
            (
                "link to a directory",
                lambda p: (
                    (self.root / "real").mkdir(),
                    p.symlink_to(self.root / "real"),
                ),
            ),
        ):
            with self.subTest(name=name):
                make(self.private)
                result = private_channel.remove_empty(self.private)
                self.assertFalse(result["absent"])
                self.assertEqual(result["error"], "not a directory")
                self.assertTrue(os.path.lexists(self.private))
                self.private.unlink()

    @unittest.skipIf(os.geteuid() == 0, "root reads through a closed directory")
    def test_an_unreadable_parent_is_no_proof(self):
        closed = self.root / "closed"
        closed.mkdir()
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        result = private_channel.remove_empty(closed / "private")
        self.assertFalse(result["absent"])
        self.assertIn("PermissionError", result["error"])


class PrivateChannelClose(unittest.TestCase):
    """close's own decision: with a producer possibly left, the directory is neither removed nor proven gone.
    The producer and container steps answer as the guest's would; the directory is real."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.private = Path(self.tmp.name) / "private"
        self.private.mkdir(mode=0o700)

    def close(self, left, removed, errors):
        with (
            patch.object(private_channel, "stop_owner", return_value=left),
            patch.object(
                private_channel,
                "remove_mounting_containers",
                return_value=(removed, errors),
            ),
        ):
            return private_channel.close(str(self.private), "gateuser")

    def test_an_empty_directory_with_no_producer_left_is_removed_and_proven(self):
        record = self.close(0, ["c1"], [])
        self.assertTrue(record["proven_absent"])
        self.assertFalse(self.private.exists())
        self.assertEqual(record["containers_removed"], ["c1"])

    def test_a_process_left_keeps_the_directory_unproven(self):
        record = self.close(1, [], [])
        self.assertFalse(record["proven_absent"])
        self.assertTrue(self.private.exists())

    def test_a_container_that_could_not_be_checked_keeps_the_directory_unproven(self):
        record = self.close(0, [], ["c2 could not be inspected"])
        self.assertFalse(record["proven_absent"])
        self.assertTrue(self.private.exists())


class PrivateChannelProbes(unittest.TestCase):
    """The producer and container probes: only a positively read answer proves anything. The guest's pkill, pgrep
    and docker answer from a script here; the private directory is real."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.private = Path(self.tmp.name) / "private"
        self.private.mkdir(mode=0o700)

    def close(self, answers):
        """ANSWERS maps a command's first two words to (returncode, stdout)."""

        def run(argv, capture_output=True, text=False):
            key = " ".join(argv[:2])
            code, out = answers.get(key, (0, ""))
            return SimpleNamespace(
                returncode=code,
                stdout=out if text else out.encode(),
                stderr="" if text else b"",
            )

        with (
            patch.object(private_channel.subprocess, "run", run),
            patch.object(private_channel, "GRACE_SECONDS", 0),
        ):
            return private_channel.close(str(self.private), "gateuser")

    def test_no_producer_and_no_container_is_proven(self):
        record = self.close({"pgrep -u": (1, ""), "docker ps": (0, "")})
        self.assertTrue(record["proven_absent"], record)
        self.assertFalse(self.private.exists())

    def test_an_unreadable_process_table_is_no_proof(self):
        record = self.close({"pgrep -u": (2, ""), "docker ps": (0, "")})
        self.assertFalse(record["proven_absent"], record)
        self.assertEqual(record["error"], "the process table could not be read")
        self.assertEqual(record["container_errors"], [])
        self.assertTrue(self.private.exists())

    def test_a_live_producer_is_no_proof(self):
        record = self.close({"pgrep -u": (0, "123\n"), "docker ps": (0, "")})
        self.assertFalse(record["proven_absent"], record)
        self.assertTrue(self.private.exists())

    def test_malformed_mounts_are_no_proof(self):
        for mounts in (
            '{"Source": "%s"}' % self.private,
            "[null]",
            '[{"Destination": "/x"}]',
            '[{"Source": 3}]',
            "null",
            "not json",
        ):
            with self.subTest(mounts=mounts):
                self.private.mkdir(mode=0o700, exist_ok=True)
                record = self.close(
                    {
                        "pgrep -u": (1, ""),
                        "docker ps": (0, "c1\n"),
                        "docker inspect": (0, mounts),
                    }
                )
                self.assertFalse(record["proven_absent"], record)
                self.assertTrue(self.private.exists())

    def test_a_container_mounting_elsewhere_is_left_and_proof_holds(self):
        record = self.close(
            {
                "pgrep -u": (1, ""),
                "docker ps": (0, "c1\n"),
                "docker inspect": (
                    0,
                    '[{"Source": "/elsewhere", "Destination": "/x"}]',
                ),
            }
        )
        self.assertTrue(record["proven_absent"], record)
        self.assertEqual(record["containers_removed"], [])

    def test_a_container_mounting_the_directory_is_removed(self):
        record = self.close(
            {
                "pgrep -u": (1, ""),
                "docker ps": (0, "c1\n"),
                "docker inspect": (
                    0,
                    '[{"Source": "%s/run", "Destination": "/r"}]' % self.private,
                ),
            }
        )
        self.assertTrue(record["proven_absent"], record)
        self.assertEqual(record["containers_removed"], ["c1"])


class PairTransport:
    """Every command the release executor sends; CLOSURE_EXIT answers the private channel's closure."""

    def __init__(
        self, closure_exit=0, closure_stdout='{"absent": true, "proven_absent": true}'
    ):
        self.commands = []
        self.copies = []
        self.closure_exit = closure_exit
        self.closure_stdout = closure_stdout

    def run(self, command, *, timeout, check):
        self.commands.append(command)
        if "vm_gate/private_channel.py close" in command:
            return SimpleNamespace(
                returncode=self.closure_exit, stdout=self.closure_stdout, stderr=""
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def copy(self, source, target, *, timeout, download=False):
        self.copies.append((str(source), str(target)))


class PairExecutor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name) / "vm-0123"
        self.directory.mkdir()
        self.pair_dir = Path(self.tmp.name) / "pair"
        self.admitted = release.admit_pair(
            self.pair_dir, write_pair(self.pair_dir), "linux/amd64"
        )
        self.source_bundle = Path(self.tmp.name) / "pair-source.bundle"
        self.source_bundle.write_bytes(b"bundle")

    def executor(self, transport, *, pair=True):
        inputs = {
            "bundle": Path(self.tmp.name) / "cloud.bundle",
            "archive": None,
            "hermes_key": None,
            "sink": None,
        }
        if pair:
            inputs["pair"] = self.admitted
            inputs["private"] = "/run/vm-gate-private-vm-0123"
            inputs["pair_source"] = {
                "bundle": self.source_bundle,
                "sha256": hashlib.sha256(b"bundle").hexdigest(),
            }
        executor = release.ReleaseExecutor(
            {"ledger": "/tmp/fixture/ledger", "owner": "fixture"},
            self.directory,
            {"sha": "f" * 40},
            "true",
            None,
            release=inputs,
        )
        executor.transport = transport
        executor.deadline = 10**12
        return executor

    def test_prepare_uploads_the_pair_read_only_and_makes_the_private_directory(self):
        transport = PairTransport()
        with patch.object(Executor, "prepare", lambda self, server, timeout: None):
            self.executor(transport).prepare({}, 30)
        commands = "\n".join(transport.commands)
        pair = "/opt/vm-gate/release-files/pair"
        self.assertIn(
            f"install -d -m 0755 -o root -g root /opt/vm-gate/release-files {pair}",
            commands,
        )
        targets = dict((Path(target).name, target) for _, target in transport.copies)
        self.assertEqual(targets["aweb-release-pair"], pair + "/aweb-release-pair")
        self.assertIn(
            f"chown root:root {pair}/aweb-release-pair && chmod 0555 {pair}/aweb-release-pair",
            commands,
        )
        self.assertIn(
            f"chown root:root {pair}/build-receipt.json && chmod 0444 {pair}/build-receipt.json",
            commands,
        )
        self.assertIn(
            f"chown root:root {pair}/aweb-0.0.0-dev.aaaaaaaa-linux-amd64.tar.gz && "
            f"chmod 0444 {pair}/aweb-0.0.0-dev.aaaaaaaa-linux-amd64.tar.gz",
            commands,
        )
        self.assertIn(f"chmod 0555 {pair}", commands)
        self.assertIn(
            "install -d -m 0700 -o gateuser -g gateuser /run/vm-gate-private-vm-0123",
            commands,
        )
        # The pair's source: its bundle read-only, then a root-owned read-only repository checked against it.
        self.assertEqual(
            targets["pair-source.bundle"],
            "/opt/vm-gate/release-files/pair-source.bundle",
        )
        self.assertIn(
            "chmod 0444 /opt/vm-gate/release-files/pair-source.bundle", commands
        )
        source = [
            c
            for c in transport.commands
            if "pair-source.git" in c and "init --quiet --bare" in c
        ]
        self.assertEqual(len(source), 1)
        self.assertIn(
            hashlib.sha256(b"bundle").hexdigest()
            + "  /opt/vm-gate/release-files/pair-source.bundle",
            source[0],
        )
        self.assertIn(self.admitted["source_revision"], source[0])
        self.assertIn(self.admitted["source_tree"], source[0])
        self.assertIn(
            "chmod -R a-w /opt/vm-gate/release-files/pair-source.git", source[0]
        )
        self.assertIn("symbolic-ref HEAD refs/heads/pair-source", source[0])
        # HEAD and the ref are set before they are checked, and both are checked.
        self.assertLess(
            source[0].index("symbolic-ref HEAD"),
            source[0].index("rev-parse --verify HEAD"),
        )
        # The directory is closed to writes only after every file is in it.
        closed = transport.commands.index(f"chmod 0555 {pair}")
        uploads = [
            i
            for i, c in enumerate(transport.commands)
            if c.startswith("chown root:root " + pair + "/")
        ]
        self.assertEqual(len(uploads), 3)
        self.assertGreater(closed, max(uploads))

    def test_collection_is_refused_unless_the_private_directory_is_proven_absent(self):
        for name, exit_code, stdout in (
            (
                "still present",
                1,
                '{"absent": false, "error": null, "proven_absent": false}',
            ),
            (
                "unreadable",
                1,
                '{"absent": false, "error": "PermissionError", "proven_absent": false}',
            ),
            (
                "a zero exit that does not say proven",
                0,
                '{"absent": true, "proven_absent": false}',
            ),
            ("the closure itself failed", 70, ""),
        ):
            with self.subTest(name=name):
                transport = PairTransport(closure_exit=exit_code, closure_stdout=stdout)
                collected = []
                with patch.object(
                    Executor,
                    "collect",
                    lambda self, server, timeout: collected.append(1),
                ):
                    with self.assertRaisesRegex(Infrastructure, "private"):
                        self.executor(transport).collect({}, 30)
                self.assertEqual(collected, [])
                closure = [
                    c for c in transport.commands if "private_channel.py close" in c
                ]
                self.assertEqual(len(closure), 1)
                self.assertIn("/run/vm-gate-private-vm-0123", closure[0])
                record = json.loads(
                    (self.directory / "private-closure.json").read_text()
                )
                self.assertFalse(record["proven_absent"])

    def test_collection_proceeds_after_the_absence_proof(self):
        transport = PairTransport()
        collected = []
        with patch.object(
            Executor,
            "collect",
            lambda self, server, timeout: collected.append(1) or {"ok": True},
        ):
            result = self.executor(transport).collect({}, 30)
        self.assertEqual(result, {"ok": True})
        self.assertEqual(collected, [1])
        self.assertTrue(
            json.loads((self.directory / "private-closure.json").read_text())[
                "proven_absent"
            ]
        )

    def test_a_run_without_a_pair_has_no_private_closure(self):
        transport = PairTransport()
        with patch.object(
            Executor, "collect", lambda self, server, timeout: {"ok": True}
        ):
            self.executor(transport, pair=False).collect({}, 30)
        self.assertFalse([c for c in transport.commands if "private_channel" in c])
        self.assertFalse((self.directory / "private-closure.json").exists())


if __name__ == "__main__":
    unittest.main()


class SharedPairLayer(unittest.TestCase):
    """The pair's guest recheck and environment, shared by every route that carries an admitted pair. The
    recheck runs in real bash over real files."""

    def setUp(self):
        self.source = Path(self.enterContext(tempfile.TemporaryDirectory())) / "pair"
        receipt = write_pair(self.source)
        self.pair = release.admit_pair(self.source, receipt, "linux/amd64")
        self.guest = (
            Path(self.enterContext(tempfile.TemporaryDirectory())) / "guest-pair"
        )
        shutil.copytree(self.source, self.guest)

    def recheck(self):
        return subprocess.run(
            [
                "bash",
                "-c",
                "set -u\n"
                + release.pair_recheck(self.pair, str(self.guest))
                + "exit 0\n",
            ],
            capture_output=True,
        ).returncode

    def test_the_admitted_files_pass_the_guest_recheck(self):
        self.assertEqual(self.recheck(), 0)

    def test_a_changed_byte_or_an_extra_file_stops_before_the_gate(self):
        installer = self.guest / "aweb-release-pair"
        installer.write_bytes(INSTALLER + b"x")
        self.assertEqual(self.recheck(), 70)
        installer.write_bytes(INSTALLER)
        (self.guest / "extra").write_text("not admitted")
        self.assertEqual(self.recheck(), 70)

    def test_the_gate_reads_where_the_pair_is_the_receipt_pin_and_the_executable(self):
        self.assertEqual(
            release.pair_environment(self.pair, "/opt/pair"),
            [
                "AWEB_GATE_PAIR_DIR=/opt/pair",
                f"AWEB_GATE_PAIR_RECEIPT_SHA256={self.pair['receipt']['sha256']}",
                f"AWEB_GATE_PAIR_EXECUTABLE_SHA256={EXECUTABLE}",
            ],
        )
