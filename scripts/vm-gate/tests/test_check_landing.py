import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


TOOLING = Path(__file__).resolve().parents[1]
CHECKER = TOOLING / "check-landing.sh"
RULES = TOOLING / "landing-patterns.txt"


class CheckLandingTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        self.origin = scratch / "origin repo"
        self.repo = scratch / "landing repo"
        self.git("init", "--quiet", "--initial-branch=main", str(self.origin))
        rules = self.origin / RULES.relative_to(TOOLING.parent.parent)
        rules.parent.mkdir(parents=True)
        shutil.copyfile(RULES, rules)
        self.commit("README.md", "Current design.\n")
        self.git("clone", "--quiet", str(self.origin), str(self.repo))

    def git(self, *args):
        subprocess.run(
            ["git", "-C", str(self.origin.parent), *args],
            capture_output=True,
            text=True,
            check=True,
        )

    def commit(self, file, text):
        path = self.origin / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        self.git("-C", str(self.origin), "add", ".")
        self.git(
            "-C",
            str(self.origin),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "--quiet",
            "-m",
            "landing check fixture",
        )

    def check(self, ref="refs/remotes/origin/main", *, repo=None):
        return subprocess.run(
            [str(CHECKER), str(repo or self.repo), ref], capture_output=True, text=True
        )

    def test_clean_ref_ignores_the_pattern_catalog(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("No landing check matches", result.stdout)

    def test_each_group_reports_a_planted_line_and_fails(self):
        # Construct the sample strings at runtime so the test source stays clean.
        examples = [
            (
                "citations of removed designs and deleted heads",
                "README.md",
                "standing-" + "proof-and-feed",
            ),
            (
                "wording that keeps a narrower or older thing",
                "docs/plan.md",
                "FOR " + "NOW",
            ),
            (
                "mechanisms the agreed pages removed",
                "cli/go/obsolete.go",
                "feed_" + "barrier",
            ),
        ]
        for title, file, line in examples:
            with self.subTest(group=title):
                self.commit(file, line + "\n")
                result = self.check()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                group_output = result.stdout.split(f"-- {title}\n", 1)[1].split(
                    "\n-- ", 1
                )[0]
                self.assertIn(f":{file}:1:{line}", group_output)
                # Clear the line before planting the next group.
                self.commit(file, "Current design.\n")

    def test_invalid_ref_is_an_error(self):
        result = self.check("no-such-ref")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("cannot resolve", result.stderr)

    def test_a_subdirectory_checks_the_whole_checkout(self):
        self.commit("docs/drift.md", "FOR " + "NOW\n")
        subdirectory = self.repo / "unrelated directory"
        subdirectory.mkdir()

        result = self.check(repo=subdirectory)

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(":docs/drift.md:1:", result.stdout)

    def test_deleted_remote_branch_is_an_error_after_a_successful_fetch(self):
        ref = "refs/remotes/origin/candidate"
        self.git("-C", str(self.origin), "branch", "candidate")
        initial = self.check(ref)
        self.assertEqual(initial.returncode, 0, initial.stdout + initial.stderr)
        self.git("-C", str(self.origin), "branch", "-D", "candidate")

        result = self.check(ref)

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(f"cannot resolve {ref}", result.stderr)
        self.assertNotIn("cannot fetch", result.stderr)

    def test_failed_fetch_does_not_scan_a_stale_remote_ref(self):
        self.origin.rename(self.origin.with_name("unavailable"))
        result = self.check()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("cannot fetch origin", result.stderr)
