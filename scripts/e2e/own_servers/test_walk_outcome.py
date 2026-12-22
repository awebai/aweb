"""Controls for walk.terminal_outcome, the screened record of a failed terminal call.

python3 -B scripts/e2e/own_servers/test_walk_outcome.py
"""

import sys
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


if __name__ == "__main__":
    unittest.main()
