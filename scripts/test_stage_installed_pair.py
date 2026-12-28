"""Controls for scripts/stage_installed_pair.py: only a pair matching every pin is staged, as exactly its three
files, read-only, the installer executable; anything else stages nothing."""

from contextlib import redirect_stdout
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import stage_installed_pair as staging  # noqa: E402
from test_installed_lane import pair  # noqa: E402


class Source(unittest.TestCase):
    """A pair is the candidate's when everything it was built from is the same in both commits."""

    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.git("init", "-q")
        for path in (*staging.BUILT_FROM, "other.txt"):
            self.change(path)
        self.built = self.commit()

    def git(self, *argv):
        identity = ("-c", "user.name=t", "-c", "user.email=t@invalid")
        return subprocess.run(
            ["git", *identity, *argv],
            cwd=self.repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def change(self, path, text="first"):
        target = self.repo / path
        if not target.suffix:
            target = target / "file"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "c")
        return self.git("rev-parse", "HEAD")

    def check(self):
        staging.check_source({"source_revision": self.built}, self.repo)

    def test_a_pair_from_an_earlier_commit_with_the_same_source_is_the_candidate_s(
        self,
    ):
        self.check()
        self.change("other.txt", "second")
        self.commit()
        self.check()

    def test_a_pair_from_other_source_is_refused(self):
        for path in staging.BUILT_FROM:
            with self.subTest(path=path):
                self.change(path, f"changed {path}")
                self.commit()
                with self.assertRaisesRegex(staging.PairRefused, path):
                    self.check()
                self.built = self.git("rev-parse", "HEAD")
                self.check()

    def test_a_pair_from_a_commit_the_checkout_lacks_is_refused(self):
        self.built = "0" * 40
        with self.assertRaisesRegex(staging.PairRefused, "0" * 40):
            self.check()

    def test_everything_the_builder_reads_is_compared(self):
        builder = Path(__file__).with_name("build-aweb-dev-pair.sh").read_text()
        for path in staging.BUILT_FROM[:3]:
            self.assertIn(path, builder)


class Stage(unittest.TestCase):
    def setUp(self):
        self.source = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.environ = pair(self.source)
        (self.source / "unrelated.txt").write_text(
            "not part of the pair", encoding="utf-8"
        )
        self.dest = (
            Path(self.enterContext(tempfile.TemporaryDirectory())) / "installed-pair"
        )

    def tearDown(self):
        if self.dest.exists():
            os.chmod(self.dest, 0o755)

    def test_the_admitted_pair_is_staged_as_its_three_files_read_only(self):
        staged = staging.stage(self.source, self.dest, self.environ)
        self.assertEqual(
            sorted(p.name for p in self.dest.iterdir()),
            [
                "aweb-0.0.0-dev.x-linux-amd64.tar.gz",
                "aweb-release-pair",
                "build-receipt.json",
            ],
        )
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o555)
        self.assertEqual(
            stat.S_IMODE((self.dest / "aweb-release-pair").stat().st_mode), 0o555
        )
        self.assertEqual(
            stat.S_IMODE((self.dest / "build-receipt.json").stat().st_mode), 0o444
        )
        self.assertEqual(staged["archive"].parent, self.dest)

    def test_a_pair_off_any_pin_stages_nothing(self):
        for variable in staging.PINS.values():
            with self.assertRaises(staging.PairRefused):
                staging.stage(
                    self.source, self.dest, {**self.environ, variable: "0" * 64}
                )
            self.assertFalse(self.dest.exists())

    def test_a_receipt_naming_a_file_outside_the_pair_is_refused(self):
        receipt = (self.source / "build-receipt.json").read_text(encoding="utf-8")
        (self.source / "build-receipt.json").write_text(
            receipt.replace('"aweb-release-pair"', '"../aweb-release-pair"'),
            encoding="utf-8",
        )
        with self.assertRaises(staging.PairRefused):
            staging.admitted_pair(
                self.source,
                {
                    **self.environ,
                    "AWEB_GATE_PAIR_RECEIPT_SHA256": staging.sha256(
                        self.source / "build-receipt.json"
                    ),
                },
            )

    def test_an_existing_destination_is_refused(self):
        self.dest.mkdir()
        with self.assertRaises(FileExistsError):
            staging.stage(self.source, self.dest, self.environ)


if __name__ == "__main__":
    unittest.main()


class Identity(unittest.TestCase):
    """The pair's identity for the gate's ledger key: the same pair always gives the same identity, and any
    change to a pinned file or to what the receipt names gives another."""

    def setUp(self):
        self.source = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.environ = pair(self.source)

    def test_the_identity_binds_every_pin_and_the_receipt_s_source_bundle_and_target(
        self,
    ):
        first = staging.identity(self.source, self.environ)
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertEqual(staging.identity(self.source, self.environ), first)
        manifest = staging.manifest(staging.admitted_pair(self.source, self.environ))
        self.assertEqual(
            sorted(manifest),
            [
                "archive_sha256",
                "bundle_sha256",
                "executable_sha256",
                "installer_sha256",
                "receipt_sha256",
                "source_revision",
                "source_tree",
                "target",
                "version",
            ],
        )

    def test_another_pair_has_another_identity(self):
        first = staging.identity(self.source, self.environ)
        other = Path(self.enterContext(tempfile.TemporaryDirectory()))
        environ = pair(other)
        (other / "aweb-release-pair").write_bytes(b"another installer")
        receipt = (other / "build-receipt.json").read_text(encoding="utf-8")
        new = staging.sha256(other / "aweb-release-pair")
        (other / "build-receipt.json").write_text(
            receipt.replace(environ["AWEB_GATE_PAIR_INSTALLER_SHA256"], new),
            encoding="utf-8",
        )
        environ = {
            **environ,
            "AWEB_GATE_PAIR_INSTALLER_SHA256": new,
            "AWEB_GATE_PAIR_RECEIPT_SHA256": staging.sha256(
                other / "build-receipt.json"
            ),
        }
        self.assertNotEqual(staging.identity(other, environ), first)

    def test_a_pair_off_its_pins_has_no_identity(self):
        with self.assertRaises(staging.PairRefused):
            staging.identity(
                self.source, {**self.environ, "AWEB_GATE_PAIR_ARCHIVE_SHA256": "0" * 64}
            )


class CommandLine(unittest.TestCase):
    def test_identity_prints_the_pair_s_identity_and_anything_else_is_a_usage_error(
        self,
    ):
        source = Path(self.enterContext(tempfile.TemporaryDirectory()))
        environ = pair(source)
        printed = io.StringIO()
        with unittest.mock.patch.dict(os.environ, environ), redirect_stdout(printed):
            staging.main(["identity", str(source)])
        self.assertEqual(printed.getvalue(), staging.identity(source, environ) + "\n")
        for argv in (
            [],
            ["identity"],
            ["stage", str(source)],
            ["copy", str(source), "x"],
        ):
            with self.assertRaises(SystemExit):
                staging.main(argv)
