import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


TOOLING = Path(__file__).resolve().parents[1]
ROOT = TOOLING.parent.parent
CHECKER = TOOLING / "check-landing.sh"
RULES = TOOLING / "landing-patterns.txt"
WORKFLOW = ROOT / ".github/workflows/test.yml"


class CheckLandingTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        self.origin = scratch / "origin repo"
        self.repo = scratch / "landing repo"
        self.git("init", "--quiet", "--initial-branch=main", str(self.origin))
        rules = self.origin / RULES.relative_to(ROOT)
        rules.parent.mkdir(parents=True)
        shutil.copyfile(RULES, rules)
        self.commit("README.md", "Current design.\n")
        self.git("clone", "--quiet", str(self.origin), str(self.repo))

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.origin.parent), *args],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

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

    def check(self, ref="refs/remotes/origin/main", *, base=None, repo=None):
        args = [str(CHECKER), str(repo or self.repo), ref]
        if base is not None:
            args.append(base)
        return subprocess.run(args, capture_output=True, text=True)

    def aw_base(self):
        self.commit("cli/go/cmd/aw/main.go", "package main\n")
        self.git("-C", str(self.origin), "branch", "one-organisation")

    def test_frozen_awid_change_fails(self):
        self.aw_base()
        self.commit("cli/go/awid/transport.go", "package awid\n")

        result = self.check()

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cli/go/awid/transport.go", result.stdout.splitlines())

    def test_native_awid_change_passes_against_the_merge_base(self):
        self.aw_base()
        self.commit("cli/go/aweb/awid/transport.go", "package awid\n")
        self.git("-C", str(self.origin), "switch", "--quiet", "one-organisation")
        self.commit("cli/go/awid/upstream.go", "package awid\n")

        result = self.check()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_default_base_refreshes_with_a_narrow_fetch_refspec(self):
        self.aw_base()
        initial = self.check()
        self.assertEqual(initial.returncode, 0, initial.stdout + initial.stderr)
        self.git("-C", str(self.repo), "remote", "set-branches", "origin", "main")
        self.git("-C", str(self.origin), "switch", "--quiet", "one-organisation")
        self.commit("cli/go/awid/upstream.go", "package awid\n")
        self.git("-C", str(self.origin), "switch", "--quiet", "main")
        self.git(
            "-C", str(self.origin), "merge", "--quiet", "--ff-only", "one-organisation"
        )
        self.commit("README.md", "Current design with an unrelated edit.\n")

        result = self.check()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_explicit_base_reports_all_frozen_changes(self):
        self.aw_base()
        self.git("-C", str(self.origin), "rm", "--quiet", "cli/go/cmd/aw/main.go")
        for file in (
            "approval/check.go",
            "awconfig/config.go",
            "chat/chat.go",
            "internal/wake/embedded.mjs",
            "run/run.go",
            "client.go",
            "go.mod",
            "go.sum",
        ):
            self.commit(f"cli/go/{file}", "fixture\n")

        result = self.check(base="refs/remotes/origin/one-organisation")

        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            {line for line in result.stdout.splitlines() if line.startswith("cli/go/")},
            {
                "cli/go/approval/check.go",
                "cli/go/awconfig/config.go",
                "cli/go/chat/chat.go",
                "cli/go/cmd/aw/main.go",
                "cli/go/internal/wake/embedded.mjs",
                "cli/go/run/run.go",
                "cli/go/client.go",
                "cli/go/go.mod",
                "cli/go/go.sum",
            },
        )

    def test_missing_default_base_for_aw_is_an_error(self):
        self.commit("cli/go/cmd/aw/main.go", "package main\n")

        result = self.check()

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("origin/one-organisation", result.stderr)

    def test_frozen_only_uses_local_refs_without_content_scans(self):
        self.aw_base()
        self.commit("docs/drift.md", "FOR " + "NOW\n")
        command = [str(CHECKER), "--frozen-aw-only", str(self.origin), "HEAD"]

        result = subprocess.run(
            [*command, "one-organisation"], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        self.commit("cli/go/awid/transport.go", "package awid\n")
        result = subprocess.run(
            [*command, "one-organisation"], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cli/go/awid/transport.go", result.stdout.splitlines())

    def test_frozen_aw_workflow_uses_the_base_of_a_shallow_pr_merge(self):
        self.aw_base()
        origin = ("-C", str(self.origin))
        event_base = self.git(*origin, "rev-parse", "one-organisation")
        self.git(*origin, "switch", "--quiet", "-c", "pr", event_base)
        self.commit("cli/go/aweb/awid/transport.go", "package awid\n")
        self.git(*origin, "switch", "--quiet", "one-organisation")
        self.commit("cli/go/awid/upstream.go", "package awid\n")

        # Replay the workflow's base setting with the older SHA from the event.
        base = next(
            line.strip().removeprefix("AW_FROZEN_BASE: ")
            for line in WORKFLOW.read_text().splitlines()
            if line.strip().startswith("AW_FROZEN_BASE: ")
        ).replace("${{ github.event.pull_request.base.sha }}", event_base)

        frozen_path = "cli/go/awid/transport.go"
        for branch, expected in (("clean-merge", 0), ("frozen-merge", 1)):
            with self.subTest(branch=branch):
                if expected:
                    self.git(*origin, "switch", "--quiet", "pr")
                    self.commit(frozen_path, "package awid\n")
                self.git(*origin, "switch", "--quiet", "-c", branch, "one-organisation")
                self.git(
                    *origin,
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    "merge",
                    "--quiet",
                    "--no-ff",
                    "--no-edit",
                    "pr",
                )
                checkout = self.repo.parent / branch
                self.git(
                    "clone",
                    "--quiet",
                    "--depth=2",
                    "--branch",
                    branch,
                    self.origin.as_uri(),
                    str(checkout),
                )
                history = self.git("-C", str(checkout), "rev-list", "HEAD").splitlines()
                self.assertNotIn(event_base, history)
                result = subprocess.run(
                    [str(CHECKER), "--frozen-aw-only", str(checkout), "HEAD", base],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    result.returncode, expected, result.stdout + result.stderr
                )
                paths = [
                    line
                    for line in result.stdout.splitlines()
                    if line.startswith("cli/go/")
                ]
                self.assertEqual(paths, [frozen_path] if expected else [])

    def test_release_scope_checks_command_without_inherited_library_paths(self):
        self.aw_base()
        command = [
            str(CHECKER),
            "--frozen-aw-release",
            str(self.origin),
            "HEAD",
            "one-organisation",
        ]

        self.commit("cli/go/internal/logschain/chain.go", "package logschain\n")
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        self.commit("cli/go/cmd/aw/main.go", "package main\n\nfunc main() {}\n")
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cli/go/cmd/aw/main.go", result.stdout.splitlines())

    def test_a_frozen_change_passes_only_in_the_state_the_ordered_list_records(self):
        self.aw_base()
        tooling = self.origin.parent / "tooling"
        tooling.mkdir()
        checker = shutil.copy(CHECKER, tooling / CHECKER.name)
        kept, gone = "cli/go/cmd/aw/kept_test.go", "cli/go/cmd/aw/gone_test.go"
        self.commit(kept, "package main\n")
        self.commit(gone, "package main\n")
        self.git("-C", str(self.origin), "branch", "before")
        self.commit(kept, "package main\n\n// ordered\n")
        (self.origin / gone).unlink()
        self.commit("README.md", "Ordered change.\n")
        blob = self.git("-C", str(self.origin), "rev-parse", f"HEAD:{kept}")
        command = [checker, "--frozen-aw-only", str(self.origin), "HEAD", "before"]

        def run():
            return subprocess.run(command, capture_output=True, text=True)

        unlisted = run()
        self.assertEqual(unlisted.returncode, 1, unlisted.stdout + unlisted.stderr)
        self.assertEqual(unlisted.stdout.splitlines()[2:], [gone, kept])

        ordered = tooling / "frozen-aw-ordered-changes.txt"
        ordered.write_text(f"# reason\n100644 {blob} {kept}\ndeleted {gone}\n")
        listed = run()
        self.assertEqual(listed.returncode, 0, listed.stdout + listed.stderr)

        (self.origin / kept).chmod(0o755)
        self.commit("README.md", "Mode-only change.\n")
        mode_only = run()
        self.assertEqual(mode_only.returncode, 1, mode_only.stdout + mode_only.stderr)
        self.assertEqual(mode_only.stdout.splitlines()[2:], [kept])
        (self.origin / kept).chmod(0o644)

        self.commit(kept, "package main\n\n// a later edit\n")
        self.commit(gone, "package main\n\n// back\n")
        later = run()
        self.assertEqual(later.returncode, 1, later.stdout + later.stderr)
        self.assertEqual(later.stdout.splitlines()[2:], [gone, kept])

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
