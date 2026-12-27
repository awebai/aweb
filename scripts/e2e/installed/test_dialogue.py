"""Controls for dialogue.py: real PTY children (sh scripts that prompt and read with echo off, as the native does),
never a stubbed terminal.

    python3 -B controls_dialogue.py
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dialogue  # noqa: E402

SECRET = "correct horse battery staple 1234"


def sh(script):
    return ["sh", "-c", script]


ASK = 'printf "%s" "$1"; read -r reply; '


class Dialogue(unittest.TestCase):
    def test_prompts_are_answered_in_the_order_they_appear_and_recorded(self):
        script = (
            ASK.replace("$1", "Paste the invitation you were sent: ")
            + 'test "$reply" = inv || exit 3; '
            + ASK.replace("$1", "Passphrase for that human key: ")
            + f'test "$reply" = "{SECRET}" || exit 4; '
            + 'echo \'{"status":"registered"}\''
        )
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule("paste", r"Paste the invitation you were sent: ", "inv"),
                dialogue.Rule(
                    "unlock",
                    r"Passphrase for that human key: ",
                    SECRET,
                    repeat=True,
                    secret=True,
                ),
            ],
            timeout=20,
        )
        self.assertEqual((result["exit"], result["error"]), (0, None))
        self.assertEqual(result["prompts"], ["paste", "unlock"])
        self.assertIn('{"status":"registered"}', result["stdout"])

    def test_a_repeating_rule_answers_every_appearance(self):
        unlock = (
            ASK.replace("$1", "Passphrase for that human key: ")
            + f'test "$reply" = "{SECRET}" || exit 4; '
        )
        result = dialogue.terminal(
            sh(unlock * 3 + "echo done"),
            [
                dialogue.Rule(
                    "unlock",
                    r"Passphrase for that human key: ",
                    SECRET,
                    repeat=True,
                    secret=True,
                )
            ],
            timeout=20,
        )
        self.assertEqual(result["prompts"], ["unlock"] * 3)
        self.assertEqual(result["exit"], 0)

    def test_a_computed_answer_is_asked_for_only_when_its_prompt_appears(self):
        seen = []

        def code(match, remaining):
            seen.append((match.group(1), 0 < remaining <= 20))
            return "123456789012"

        script = (
            "echo before; "
            + ASK.replace(
                "$1",
                "Enter the 12-digit code B mailed to bob@x; the mail names "
                "your key fingerprint FP1: ",
            )
            + 'test "$reply" = 123456789012 || exit 5; echo ok'
        )
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule(
                    "code",
                    r"Enter the 12-digit code \S+ mailed to \S+; the mail names your key fingerprint "
                    r"(\S+): ",
                    code,
                )
            ],
            timeout=20,
        )
        self.assertEqual((result["exit"], result["prompts"]), (0, ["code"]))
        self.assertEqual(seen, [("FP1", True)])

    def test_a_non_repeating_rule_is_answered_once_then_the_child_waits_and_the_deadline_stops_it(
        self,
    ):
        script = ASK.replace("$1", "Q: ") + ASK.replace("$1", "Q: ") + "echo never"
        result = dialogue.terminal(
            sh(script), [dialogue.Rule("q", r"Q: ", "a")], timeout=2
        )
        self.assertEqual(result["prompts"], ["q"])
        self.assertIn("deadline", result["error"])
        self.assertNotEqual(result["exit"], 0)

    def test_a_secret_that_echoes_discards_the_transcript(self):
        script = (
            ASK.replace("$1", "Passphrase for that human key: ") + 'echo "got $reply"'
        )
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule(
                    "unlock",
                    r"Passphrase for that human key: ",
                    SECRET,
                    repeat=True,
                    secret=True,
                )
            ],
            timeout=20,
        )
        self.assertEqual(result["stdout"], "")
        self.assertEqual(
            result["error"], "a secret answer echoed (unlock); output discarded"
        )
        self.assertEqual(result["echoed"], ["unlock"])

    def test_only_the_secret_rule_whose_answer_echoed_is_named(self):
        # Two secret answers, read the same way; only the second is echoed back.
        script = (
            ASK.replace("$1", "Passphrase for that human key: ")
            + f'test "$reply" = "{SECRET}" || exit 4; '
            + ASK.replace("$1", "token: ")
            + 'echo "got $reply"'
        )
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule(
                    "unlock",
                    r"Passphrase for that human key: ",
                    SECRET,
                    secret=True,
                ),
                dialogue.Rule("token", r"token: ", "tok-5150-xyz", secret=True),
            ],
            timeout=20,
        )
        self.assertEqual(result["stdout"], "")
        self.assertEqual(result["echoed"], ["token"])
        self.assertEqual(
            result["error"], "a secret answer echoed (token); output discarded"
        )

    def test_nothing_is_named_when_no_secret_echoed(self):
        result = dialogue.terminal(
            sh(ASK.replace("$1", "Passphrase for that human key: ") + "echo ok"),
            [
                dialogue.Rule(
                    "unlock", r"Passphrase for that human key: ", SECRET, secret=True
                )
            ],
            timeout=20,
        )
        self.assertEqual(
            (result["exit"], result["error"], result["echoed"]), (0, None, [])
        )

    def test_a_redacted_answer_that_echoes_is_kept_only_as_its_mark(self):
        script = ASK.replace("$1", "code: ") + 'echo "got $reply"'
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule(
                    "code", r"code: ", lambda m, remaining: "987654321098", redact=True
                )
            ],
            timeout=20,
        )
        self.assertEqual((result["exit"], result["error"]), (0, None))
        self.assertNotIn("987654321098", result["stdout"])
        self.assertIn("got <code>", result["stdout"])

    def test_a_public_answer_that_echoes_is_kept(self):
        # A terminal echoes what a person types at an ordinary prompt (docker exec -it's own PTY does).
        script = (
            ASK.replace("$1", "Paste the invitation you were sent: ")
            + 'echo "got $reply"'
        )
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule(
                    "paste",
                    r"Paste the invitation you were sent: ",
                    "aweb_invitation_x",
                )
            ],
            timeout=20,
        )
        self.assertEqual((result["exit"], result["error"]), (0, None))
        self.assertIn("got aweb_invitation_x", result["stdout"])

    def test_the_first_failure_stays_the_error_when_a_secret_also_echoed(self):
        def broken(match, remaining):
            raise RuntimeError("the mail names another fingerprint")

        script = (
            ASK.replace("$1", "Passphrase for that human key: ")
            + 'echo "got $reply"; '
            + ASK.replace("$1", "code: ")
            + "echo never"
        )
        result = dialogue.terminal(
            sh(script),
            [
                dialogue.Rule(
                    "unlock",
                    r"Passphrase for that human key: ",
                    SECRET,
                    repeat=True,
                    secret=True,
                ),
                dialogue.Rule("code", r"code: ", broken),
            ],
            timeout=20,
        )
        self.assertEqual(result["stdout"], "")
        self.assertTrue(
            result["error"].startswith("the mail names another fingerprint"),
            result["error"],
        )
        self.assertIn("output discarded", result["error"])

    def test_an_answer_that_cannot_be_computed_stops_the_child_and_is_the_error(self):
        def broken(match, remaining):
            raise RuntimeError("no mail arrived")

        script = ASK.replace("$1", "code: ") + "echo never"
        result = dialogue.terminal(
            sh(script), [dialogue.Rule("code", r"code: ", broken)], timeout=20
        )
        self.assertIn("no mail arrived", result["error"])
        self.assertNotEqual(result["exit"], 0)
        self.assertNotIn("never", result["stdout"])

    def test_an_answer_computed_past_the_deadline_is_never_sent(self):
        import tempfile
        import time

        marker = Path(self.enterContext(tempfile.TemporaryDirectory())) / "received"

        def late(match, remaining):
            time.sleep(remaining + 0.5)
            return "late-answer"

        script = ASK.replace("$1", "code: ") + f'touch "{marker}"; echo got'
        started = time.monotonic()
        result = dialogue.terminal(
            sh(script), [dialogue.Rule("code", r"code: ", late)], timeout=2
        )
        self.assertIn("deadline", result["error"])
        self.assertNotEqual(result["exit"], 0)
        self.assertEqual(result["prompts"], [])
        self.assertLess(time.monotonic() - started, 6)
        time.sleep(0.3)
        self.assertFalse(
            marker.exists(), "the child received an answer after the deadline"
        )

    def test_a_timely_computed_answer_is_still_sent(self):
        def timely(match, remaining):
            return "ok"

        script = ASK.replace("$1", "code: ") + 'test "$reply" = ok && echo got'
        result = dialogue.terminal(
            sh(script), [dialogue.Rule("code", r"code: ", timely)], timeout=10
        )
        self.assertEqual(
            (result["exit"], result["error"], result["prompts"]), (0, None, ["code"])
        )

    def test_the_child_s_terminal_does_not_echo(self):
        result = dialogue.terminal(
            sh('stty -a | tr " " "\\n" | grep -x -- "-echo"'), [], timeout=20
        )
        self.assertEqual(result["exit"], 0)
        self.assertIn("-echo", result["stdout"])

    def test_the_earliest_prompt_in_the_output_is_answered_first(self):
        script = 'printf "B: A: "; read -r one; read -r two; test "$one" = b && test "$two" = a && echo ok'
        result = dialogue.terminal(
            sh(script),
            [dialogue.Rule("a", r"A: ", "a"), dialogue.Rule("b", r"B: ", "b")],
            timeout=20,
        )
        self.assertEqual(result["prompts"], ["b", "a"])
        self.assertEqual(result["exit"], 0)


if __name__ == "__main__":
    unittest.main()
