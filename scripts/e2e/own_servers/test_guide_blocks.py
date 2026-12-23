"""The own-servers guide's copy, upgrade and way-back blocks, run as a person
pastes them (plain bash, no -e), with recording stand-ins for docker, git
and mv.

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
OLD = {"aweb.sql": DUMP.replace("awid", "old"), "standing.pem": "OLDKEY\n",
       "version": "own-servers-v1.0.0\n"}  # fmt: skip
NEW = {"aweb.sql": DUMP, "standing.pem": "NEWKEY\n", "version": "own-servers-v9.9.9\n"}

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

# mv as it is, except for the one rename STUB_MV_FAIL names.
MV = """#!/bin/bash
printf 'mv %s\\n' "$*" >> "$STUB_LOG"
[ "$*" = "${STUB_MV_FAIL:-}" ] && exit 1
exec /bin/mv "$@"
"""


class GuideBlocks(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        bin = self.dir / "bin"
        bin.mkdir()
        for name, text in (("docker", DOCKER), ("git", GIT), ("mv", MV)):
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
        (self.server / "copy").mkdir()
        for name, text in OLD.items():
            (self.server / "copy" / name).write_text(text)

    def files(self, copy="copy"):
        """A copy a person keeps: the directory's files."""
        here = self.server / copy
        return {p.name: p.read_text() for p in here.iterdir()} if here.exists() else {}

    def server_calls(self):
        """What reached the server: docker, and git checkout."""
        return "".join(line + "\n" for line in self.log.read_text().splitlines()
                       if line.startswith(("docker", "git checkout")))  # fmt: skip

    # Keep a copy of the server

    def test_a_copy_publishes_one_generation_and_keeps_the_earlier(self):
        self.earlier_copy()
        done = self.paste("pg_dump")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.files(), NEW)
        self.assertEqual(self.files("copy.old"), OLD)
        self.assertFalse((self.server / "copy.new").exists())

    def test_the_first_copy_publishes_one_generation(self):
        done = self.paste("pg_dump")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.files(), NEW)
        self.assertEqual(self.files("copy.old"), {})

    def test_a_failed_dump_fails_and_keeps_the_earlier_copy(self):
        self.earlier_copy()
        done = self.paste("pg_dump", STUB_PG_DUMP="fail")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.files(), OLD)

    def test_an_incomplete_dump_fails_and_keeps_the_earlier_copy(self):
        self.earlier_copy()
        done = self.paste("pg_dump", STUB_DUMP="-- PostgreSQL database dump\nCREATE")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.files(), OLD)

    def test_the_first_copy_that_fails_leaves_no_copy(self):
        done = self.paste("pg_dump", STUB_PG_DUMP="fail")
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.server / "copy").exists())

    def test_a_copy_that_fails_setting_the_earlier_aside_keeps_it_in_place(self):
        self.earlier_copy()
        done = self.paste("pg_dump", STUB_MV_FAIL="copy copy.old")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.files(), OLD)

    def test_a_copy_that_fails_at_its_last_rename_leaves_no_mixed_copy(self):
        """Gate's late-publication case: whatever `copy` holds is one whole
        copy, the earlier one is kept, and the way back changes nothing."""
        self.earlier_copy()
        done = self.paste("pg_dump", STUB_MV_FAIL="copy.new copy")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(self.files(), ({}, OLD, NEW))
        self.assertEqual(self.files("copy.old"), OLD)
        self.log.write_text("")
        back = self.paste("dropdb")
        self.assertNotEqual(back.returncode, 0)
        self.assertEqual(self.server_calls(), "")

    def test_two_failed_promotions_keep_the_earlier_copy(self):
        """Gate's two-attempt case: a second run whose last line fails again
        still leaves the earlier copy in copy.old; a third that succeeds
        publishes the new one and keeps the earlier one."""
        self.earlier_copy()
        for _ in range(2):
            done = self.paste("pg_dump", STUB_MV_FAIL="copy.new copy")
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual(self.files("copy.old"), OLD)
            self.assertIn(self.files(), ({}, NEW))
        self.log.write_text("")
        self.assertNotEqual(self.paste("dropdb").returncode, 0)
        self.assertEqual(self.server_calls(), "")
        done = self.paste("pg_dump")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.files(), NEW)
        self.assertEqual(self.files("copy.old"), OLD)

    # Later: a new version

    def test_a_failed_checkout_starts_nothing(self):
        done = self.paste("git checkout NEW-TAG", STUB_CHECKOUT="fail")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.server_calls(), "git checkout NEW-TAG\n")

    def test_the_new_version_starts_after_its_checkout(self):
        done = self.paste("git checkout NEW-TAG")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            self.server_calls(), "git checkout NEW-TAG\ndocker compose up --build -d\n"
        )

    # If the new version does not work

    def test_going_back_without_the_copy_touches_nothing(self):
        done = self.paste("dropdb")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.server_calls(), "")

    def test_going_back_with_an_incomplete_copy_touches_nothing(self):
        self.earlier_copy()
        (self.server / "copy" / "aweb.sql").write_text(
            "-- PostgreSQL database dump\nCREATE"
        )
        done = self.paste("dropdb")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.server_calls(), "")

    def test_going_back_without_its_version_touches_nothing(self):
        self.earlier_copy()
        (self.server / "copy" / "version").unlink()
        done = self.paste("dropdb")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.server_calls(), "")

    def test_going_back_with_the_copy_drops_and_restores_from_it(self):
        self.earlier_copy()
        done = self.paste("dropdb")
        self.assertEqual(done.returncode, 0, done.stderr)
        calls = self.server_calls()
        self.assertIn("git checkout own-servers-v1.0.0\n", calls)
        self.assertIn("dropdb", calls)
        self.assertTrue(calls.endswith("docker compose up --build -d\n"))


class Ownership(unittest.TestCase):
    """The walk removes only what it wrote: it refuses to start over its own
    file names, and owns a server directory before its first write there."""

    def test_a_server_directory_with_an_earlier_copy_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            server = Path(root)
            (server / "copy").mkdir()
            self.assertEqual(walk.leftovers(server), ["copy"])
            (server / "copy.old").mkdir()
            (server / "key-holder.tar").write_text("t")
            self.assertEqual(
                walk.leftovers(server), ["copy", "key-holder.tar", "copy.old"]
            )

    def test_a_clean_server_directory_is_not(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "docker-compose.yml").write_text("services: {}\n")
            self.assertEqual(walk.leftovers(Path(root)), [])

    def test_a_move_that_stops_part_way_is_cleaned_up(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            source, target = Path(a) / "server", Path(b) / "server"
            (source / "copy").mkdir(parents=True)
            target.mkdir()
            (source / ".env").write_text("SECRET=1\n")
            for name, text in NEW.items():
                (source / "copy" / name).write_text(text)

            class Stub:
                server, servers = source, {source}

                def at(self, root):
                    raise AssertionError("a move that failed must not switch trees")

            stub, real, calls = Stub(), walk.copy_private, []

            def stop_on_the_third(src, dst):
                calls.append(dst)
                if len(calls) == 3:
                    raise OSError("disk full")
                return real(src, dst)

            walk.copy_private = stop_on_the_third
            try:
                with self.assertRaises(OSError):
                    walk.Walk.move(stub, Path(b))
            finally:
                walk.copy_private = real
            self.assertTrue((target / ".env").exists())
            self.assertIn(target, stub.servers)
            failures = []

            def attempt(step):
                try:
                    step()
                except Exception as failed:
                    failures.append(failed)

            walk.Walk.remove_generated(stub, attempt)
            self.assertEqual(failures, [])
            self.assertEqual(sorted(p.name for p in target.iterdir()), [])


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
