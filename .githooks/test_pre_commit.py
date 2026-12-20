#!/usr/bin/env python3
"""Commits through the repository's pre-commit hook in a scratch clone.

Runs ruff with uvx at the version server/uv.lock pins, so it needs network
access or a warm uv cache. It runs in pull-request CI, not in the gate.
"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNFORMATTED_PY = "def f( a,b ):\n  return {'a':a,'b':b}\n"
FORMATTED_PY = 'def f(a, b):\n    return {"a": a, "b": b}\n'
UNFORMATTED_GO = "package fixture\nfunc F( ) int { return 1 }\n"


def git(root, *argv, check=True):
    return subprocess.run(
        ["git", *argv], cwd=root, check=check, capture_output=True, text=True
    )


def makefiles():
    """The Makefile and every file it includes, as make itself resolves them.

    make's database lists MAKEFILE_LIST after it has read every include, so an
    include written as an expression, or nested in another include, is found
    too. -q runs no recipe.
    """
    database = subprocess.run(
        ["make", "-pq", "-f", "Makefile"], cwd=ROOT, capture_output=True, text=True
    )
    # -q exits 1 when the default goal is out of date; 2 means make failed.
    if database.returncode not in (0, 1):
        raise RuntimeError(f"make could not read the Makefile:\n{database.stderr}")
    for line in database.stdout.splitlines():
        if line.startswith("MAKEFILE_LIST :="):
            return line.split(":=", 1)[1].split()
    raise RuntimeError("make printed no MAKEFILE_LIST")


class PreCommitHook(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        git(self.root, "init", "-qb", "main")
        git(self.root, "config", "user.name", "fixture")
        git(self.root, "config", "user.email", "fixture@example.test")
        for path in (".githooks/pre-commit", "server/uv.lock", *makefiles()):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, target)
        subprocess.run(
            ["make", "-s", "setup"], cwd=self.root, check=True, capture_output=True
        )
        git(self.root, "add", ".")
        git(self.root, "commit", "--no-verify", "-qm", "hook fixture")

    def commit(self, *paths):
        git(self.root, "add", *paths)
        return git(self.root, "commit", "-qm", "fixture", check=False)

    def test_staged_python_and_go_are_committed_formatted(self):
        (self.root / "scripts").mkdir()
        (self.root / "scripts/fixture.py").write_text(UNFORMATTED_PY)
        (self.root / "cli/go").mkdir(parents=True)
        (self.root / "cli/go/fixture.go").write_text(UNFORMATTED_GO)
        result = self.commit("scripts/fixture.py", "cli/go/fixture.go")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            git(self.root, "show", "HEAD:scripts/fixture.py").stdout, FORMATTED_PY
        )
        self.assertEqual(
            git(self.root, "show", "HEAD:cli/go/fixture.go").stdout,
            "package fixture\n\nfunc F() int { return 1 }\n",
        )
        self.assertEqual(git(self.root, "status", "--porcelain").stdout, "")

    def test_framework_python_is_committed_as_staged(self):
        # framework/ keeps its own style, and its tests pin the layout of its scripts.
        path = self.root / "framework/test/fixture.py"
        path.parent.mkdir(parents=True)
        path.write_text(UNFORMATTED_PY)
        result = self.commit("framework/test/fixture.py")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            git(self.root, "show", "HEAD:framework/test/fixture.py").stdout,
            UNFORMATTED_PY,
        )
        self.assertEqual(git(self.root, "status", "--porcelain").stdout, "")

    def test_a_merge_commits_incoming_files_as_they_arrived(self):
        """Concluding a merge formats only what the merge itself wrote: a file
        brought in unchanged from the merged branch stays as that branch has
        it, while a conflict resolved here is formatted like any change."""
        (self.root / "scripts").mkdir()
        (self.root / "scripts/resolved.py").write_text("x = 0\n")
        git(self.root, "add", "scripts/resolved.py")
        git(self.root, "commit", "--no-verify", "-qm", "base file")
        git(self.root, "checkout", "-qb", "other")
        (self.root / "scripts/incoming.py").write_text(UNFORMATTED_PY)
        (self.root / "scripts/resolved.py").write_text("x = 1\n")
        git(self.root, "add", "scripts")
        git(self.root, "commit", "--no-verify", "-qm", "other side")
        git(self.root, "checkout", "-q", "main")
        (self.root / "scripts/resolved.py").write_text("x = 2\n")
        git(self.root, "add", "scripts/resolved.py")
        git(self.root, "commit", "--no-verify", "-qm", "main side")
        merged = git(self.root, "merge", "--no-ff", "other", check=False)
        self.assertNotEqual(merged.returncode, 0, "the fixture needs a conflict")
        (self.root / "scripts/resolved.py").write_text(UNFORMATTED_PY)
        git(self.root, "add", "scripts/resolved.py")
        result = git(self.root, "commit", "--no-edit", check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            git(self.root, "show", "HEAD:scripts/incoming.py").stdout, UNFORMATTED_PY
        )
        self.assertEqual(
            git(self.root, "show", "HEAD:scripts/resolved.py").stdout, FORMATTED_PY
        )
        self.assertEqual(git(self.root, "status", "--porcelain").stdout, "")

    def test_a_partially_staged_file_is_refused(self):
        path = self.root / "scripts/fixture.py"
        path.parent.mkdir()
        path.write_text(UNFORMATTED_PY)
        git(self.root, "add", "scripts/fixture.py")
        path.write_text(UNFORMATTED_PY + "x = 1\n")
        result = git(self.root, "commit", "-qm", "fixture", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stage them fully first", result.stderr)
        self.assertIn("scripts/fixture.py", result.stderr)


if __name__ == "__main__":
    unittest.main()
