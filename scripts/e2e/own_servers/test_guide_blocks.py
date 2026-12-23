"""The own-servers guide's copy, upgrade and way-back blocks, run as a person
pastes them (plain bash, no -e), with recording stand-ins for docker and git.

python3 -B scripts/e2e/own_servers/test_guide_blocks.py
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import walk  # noqa: E402

DUMP = "-- PostgreSQL database dump\nCREATE SCHEMA awid;\n-- PostgreSQL database dump complete\n"

DOCKER = """#!/bin/bash
printf 'docker %s\\n' "$*" >> "$STUB_LOG"
case "$*" in
  *pg_dump*)
    if [ "${STUB_PG_DUMP:-}" = fail ]; then printf -- '-- PostgreSQL database dump\\n'; exit 1; fi
    printf '%s' "$STUB_DUMP" ;;
  *" cp "*) printf 'NEWKEY\\n' > "${@: -1}" ;;
esac
exit 0
"""

GIT = """#!/bin/bash
printf 'git %s\\n' "$*" >> "$STUB_LOG"
case "$1" in
  describe) printf 'own-servers-v9.9.9\\n' ;;
  checkout) [ "${STUB_CHECKOUT:-}" = fail ] && exit 1 ;;
esac
exit 0
"""


class GuideBlocks(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        bin = self.dir / "bin"
        bin.mkdir()
        for name, text in (("docker", DOCKER), ("git", GIT)):
            (bin / name).write_text(text)
            (bin / name).chmod(0o755)
        self.server = self.dir / "server"
        self.server.mkdir()
        self.log = self.dir / "calls"
        self.log.touch()
        self.env = {**os.environ, "PATH": f"{bin}:{os.environ['PATH']}",
                    "STUB_LOG": str(self.log), "STUB_DUMP": DUMP}  # fmt: skip

    def tearDown(self):
        subprocess.run(["rm", "-rf", str(self.dir)])

    def paste(self, containing, **env):
        block = walk.block(containing, texts=walk.guides(walk.ROOT))
        return subprocess.run(["bash", "-c", block], cwd=self.server, env={**self.env, **env},
                              capture_output=True, text=True)  # fmt: skip

    def earlier_copy(self):
        for name, text in (("aweb.sql", DUMP), ("standing.pem", "OLDKEY\n"), ("version", "own-servers-v1.0.0\n")):  # fmt: skip
            (self.server / name).write_text(text)

    def files(self):
        """The copy a person keeps: the three published files."""
        return {p.name: p.read_text() for p in self.server.iterdir()
                if p.name in ("aweb.sql", "standing.pem", "version")}  # fmt: skip

    def calls(self):
        return self.log.read_text()

    # Keep a copy of the server

    def test_a_copy_publishes_the_three_files_together(self):
        self.earlier_copy()
        done = self.paste("pg_dump")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.files(), {"aweb.sql": DUMP, "standing.pem": "NEWKEY\n",
                                        "version": "own-servers-v9.9.9\n"})  # fmt: skip

    def test_a_failed_dump_fails_and_keeps_the_earlier_copy(self):
        self.earlier_copy()
        before = self.files()
        done = self.paste("pg_dump", STUB_PG_DUMP="fail")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.files(), before)

    def test_an_incomplete_dump_fails_and_keeps_the_earlier_copy(self):
        self.earlier_copy()
        before = self.files()
        done = self.paste("pg_dump", STUB_DUMP="-- PostgreSQL database dump\nCREATE")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.files(), before)

    def test_the_first_copy_that_fails_leaves_no_copy(self):
        done = self.paste("pg_dump", STUB_PG_DUMP="fail")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.files(), {})

    # Later: a new version

    def test_a_failed_checkout_starts_nothing(self):
        done = self.paste("git checkout NEW-TAG", STUB_CHECKOUT="fail")
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("docker", self.calls())

    def test_the_new_version_starts_after_its_checkout(self):
        done = self.paste("git checkout NEW-TAG")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            self.calls(), "git checkout NEW-TAG\ndocker compose up --build -d\n"
        )

    # If the new version does not work

    def test_going_back_without_the_copy_touches_nothing(self):
        done = self.paste("dropdb")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), "")

    def test_going_back_with_an_incomplete_copy_touches_nothing(self):
        self.earlier_copy()
        (self.server / "aweb.sql").write_text("-- PostgreSQL database dump\nCREATE")
        done = self.paste("dropdb")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), "")

    def test_going_back_without_its_version_touches_nothing(self):
        self.earlier_copy()
        (self.server / "version").unlink()
        done = self.paste("dropdb")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), "")

    def test_going_back_with_the_copy_drops_and_restores(self):
        self.earlier_copy()
        done = self.paste("dropdb")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("dropdb", self.calls())
        self.assertTrue(self.calls().endswith("docker compose up --build -d\n"))


class Move(unittest.TestCase):
    def test_a_private_file_is_published_whole_and_private(self):
        """The target is replaced in one step by a finished copy that was
        never readable by others: under umask 022 too."""
        old = os.umask(0o022)
        try:
            with (
                tempfile.TemporaryDirectory() as here,
                tempfile.TemporaryDirectory() as there,
            ):
                source, target = Path(here) / ".env", Path(there) / ".env"
                source.write_text("SECRET=1\n")
                source.chmod(0o600)
                target.write_text("OLD\n")
                target.chmod(0o644)
                published = []
                real = os.replace

                def watch(src, dst):
                    published.append((Path(src).read_text(), Path(src).stat().st_mode & 0o777,
                                      Path(dst).read_text()))  # fmt: skip
                    return real(src, dst)

                os.replace = watch
                try:
                    walk.copy_private(source, target)
                finally:
                    os.replace = real
                self.assertEqual(published, [("SECRET=1\n", 0o600, "OLD\n")])
                self.assertEqual(target.read_text(), "SECRET=1\n")
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                self.assertEqual(
                    sorted(p.name for p in Path(there).iterdir()), [".env"]
                )
        finally:
            os.umask(old)

    def test_a_public_file_keeps_its_mode(self):
        with (
            tempfile.TemporaryDirectory() as here,
            tempfile.TemporaryDirectory() as there,
        ):
            source, target = Path(here) / "version", Path(there) / "version"
            source.write_text("v\n")
            source.chmod(0o644)
            walk.copy_private(source, target)
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)


if __name__ == "__main__":
    unittest.main()
