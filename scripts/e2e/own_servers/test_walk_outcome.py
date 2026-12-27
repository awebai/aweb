"""Controls for walk.terminal_outcome, the screened record of a failed terminal call, and for the guide's copy.

python3 -B scripts/e2e/own_servers/test_walk_outcome.py
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import walk  # noqa: E402

UNAVAILABLE = "Member standing cannot be checked right now ({}). Retry shortly."


def failed(stdout, error=None, exit=2):
    return {"exit": exit, "prompts": [], "error": error, "stdout": stdout}


class StandingDetail(unittest.TestCase):
    def test_the_server_s_fixed_detail_phrase_is_kept_with_its_role(self):
        out = UNAVAILABLE.format(
            "team statement: standing is ahead of the applied feed"
        )
        outcome = walk.terminal_outcome(failed(out))
        self.assertEqual(outcome["reasons"], ["standing_unavailable"])
        self.assertEqual(
            outcome["details"],
            ["team statement: standing is ahead of the applied feed"],
        )

    def test_an_id_statement_s_phrase_names_its_role(self):
        out = UNAVAILABLE.format("ID statement: feed observation is not fresh")
        self.assertEqual(
            walk.terminal_outcome(failed(out))["details"],
            ["ID statement: feed observation is not fresh"],
        )

    def test_a_server_phrase_without_a_role_is_kept_alone(self):
        out = UNAVAILABLE.format("this server is not following a standing feed")
        self.assertEqual(
            walk.terminal_outcome(failed(out))["details"],
            ["this server is not following a standing feed"],
        )

    def test_only_the_fixed_prefix_of_a_phrase_that_carries_text_is_kept(self):
        secretish = "decode: 0123456789abcdef-not-a-fixed-word"
        out = (
            "The member standing statement was not accepted (team statement: "
            f"standing is malformed: {secretish}). Renew it."
        )
        outcome = walk.terminal_outcome(failed(out))
        self.assertEqual(outcome["details"], ["team statement: standing is malformed"])
        self.assertNotIn(secretish, repr(outcome))

    def test_text_outside_the_closed_list_is_never_kept(self):
        out = UNAVAILABLE.format("team statement: a sentence no server writes")
        outcome = walk.terminal_outcome(failed(out))
        self.assertEqual(outcome["details"], [])
        self.assertNotIn("no server writes", repr(outcome))

    def test_an_allowlisted_phrase_outside_a_standing_sentence_is_not_kept(self):
        out = (
            "Note (team statement: standing is ahead of the applied feed): unrelated.\n"
        )
        outcome = walk.terminal_outcome(failed(out))
        self.assertEqual(outcome["reasons"], [])
        self.assertEqual(outcome["details"], [])

    def test_a_parenthesis_inside_the_detail_s_remainder_is_not_read(self):
        out = UNAVAILABLE.format(
            "team statement: feed range is malformed: "
            "x (ID statement: standing is ahead of the applied feed) y"
        )
        self.assertEqual(
            walk.terminal_outcome(failed(out))["details"],
            ["team statement: feed range is malformed"],
        )

    def test_a_standing_sentence_after_the_cli_s_prefix_keeps_its_detail(self):
        out = "aweb: Error: " + UNAVAILABLE.format(
            "team statement: standing is ahead of the applied feed"
        )
        self.assertEqual(
            walk.terminal_outcome(failed(out))["details"],
            ["team statement: standing is ahead of the applied feed"],
        )

    def test_a_success_like_output_has_no_details(self):
        self.assertEqual(walk.terminal_outcome(failed("ok\n", exit=0))["details"], [])


# machine add on the person's computer, which has no systemd
# (person.Dockerfile), as a real terminal shows it: the confirmation, then
# the refusal as reportRefusal writes it, unprefixed, to stderr
# (cli/go/aweb/cmd/aweb/errors.go:132-138; text pinned by
# cli/go/aweb/cmd/aweb/wake_service_test.go:307-309).
REFUSAL = (
    "This machine is added, but aweb could not set up its background service on it.\r\n"
    "This machine has neither launchd nor systemd, so aweb cannot keep itself running in the background."
    " Run this in a terminal of your own and leave it open, with the full path of your Node.js in place of NODE:\r\n"
    "\r\n  aweb wake run --framework-node NODE\r\n"
    "\r\nDetail: this machine's ID is did:aw:3kGyq2QdiU369rmAGRWVcjPxCqDz\r\n"
)
CONFIRM = (
    "Add this machine, so the agents on it act for you? aweb will also run in the background so mail"
    " reaches them, and Claude Code will trust their folders. [y/N] y\r\n"
)
NO_SERVICE = CONFIRM + REFUSAL


class AddedWithoutService(unittest.TestCase):
    def test_the_machine_added_without_a_service_manager_is_accepted(self):
        self.assertEqual(
            walk.added_without_service(failed(NO_SERVICE, exit=1)),
            "did:aw:3kGyq2QdiU369rmAGRWVcjPxCqDz",
        )

    def test_the_refusal_without_the_machine_s_id_is_not(self):
        out = NO_SERVICE.split("\r\nDetail:")[0]
        self.assertFalse(walk.added_without_service(failed(out, exit=1)))

    def test_an_already_added_machine_without_one_is_accepted(self):
        out = NO_SERVICE.replace("is added", "is already added")
        self.assertTrue(walk.added_without_service(failed(out, exit=1)))

    def test_the_refusal_alone_with_lf_endings_is_accepted(self):
        out = REFUSAL.replace("\r\n", "\n")
        self.assertTrue(walk.added_without_service(failed(out, exit=1)))

    def test_a_service_that_failed_otherwise_is_not(self):
        out = (
            NO_SERVICE.split("This machine has neither")[0]
            + "the service did not start\r\n"
        )
        self.assertFalse(walk.added_without_service(failed(out, exit=1)))

    def test_a_machine_that_was_not_added_is_not(self):
        out = NO_SERVICE.replace(
            "This machine is added, but", "This machine was not added, and"
        )
        self.assertFalse(walk.added_without_service(failed(out, exit=1)))

    def test_the_refusal_followed_by_another_failure_is_not(self):
        # Gate's PTY counterexample: the sentences inside a diagnostic,
        # then a different machine-add failure.
        out = (
            NO_SERVICE + "machine add failed: the registry refused the machine's ID\r\n"
        )
        self.assertFalse(walk.added_without_service(failed(out, exit=1)))

    def test_a_refusal_cut_before_the_manual_wake_instruction_is_not(self):
        out = NO_SERVICE.split("\r\n\r\n  aweb wake run")[0] + "\r\n"
        self.assertFalse(walk.added_without_service(failed(out, exit=1)))

    def test_the_refusal_starting_inside_another_line_is_not(self):
        out = CONFIRM + "diagnostic: " + REFUSAL
        self.assertFalse(walk.added_without_service(failed(out, exit=1)))

    def test_another_exit_status_is_not(self):
        self.assertFalse(walk.added_without_service(failed(NO_SERVICE, exit=2)))
        self.assertFalse(walk.added_without_service(failed(NO_SERVICE, exit=0)))

    def test_a_terminal_error_is_not(self):
        answer = failed(NO_SERVICE, error="terminal deadline; remote", exit=1)
        self.assertFalse(walk.added_without_service(answer))


class Copy(unittest.TestCase):
    def test_a_copy_that_fails_leaves_everything_that_was_there(self):
        with tempfile.TemporaryDirectory() as made:
            root = Path(made)
            for name in ("bin", "copy-20260101-000000", "part-copy-20260101-000001"):
                (root / name).mkdir()
                (root / name / "mine").write_text("mine")
            docker = root / "bin" / "docker"
            docker.write_text("#!/bin/sh\necho half\nexit 1\n")
            docker.chmod(0o755)
            env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}"}
            done = subprocess.run(
                ["bash", "-c", walk.block("pg_dump")], cwd=root, env=env
            )
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual(sorted(p.parent.name for p in root.glob("*copy-*/mine")),
                             ["copy-20260101-000000", "part-copy-20260101-000001"])  # fmt: skip
            self.assertEqual(
                len(list(root.glob("copy-*"))), 1, "a half copy has no copy's name"
            )


if __name__ == "__main__":
    unittest.main()
