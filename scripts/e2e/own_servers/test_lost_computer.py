"""What lost_computer.py takes for the lost agent's refusal, against the
client's own answers on a real server and registry."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lost_computer  # noqa: E402

REVOKED = "This team certificate has been revoked. Ask the team's owner for a new certificate."


def said(exit_code, **answer):
    return json.dumps(answer) + f"\nexit {exit_code}\n"


class LostAgentAnswer(unittest.TestCase):
    def judged(self, wanted, text):
        got = lost_computer.lost_agent_answer(text)
        self.assertEqual(got.split(":")[0], wanted, text)

    def test_an_inbox_is_an_accepted_agent(self):
        self.judged("accepted", said(0, messages=[], has_more=False))

    def test_a_revoked_certificate_is_a_refusal(self):
        self.judged("refused", said(2, error={
            "code": "http_error", "message": REVOKED, "http_status": 401,
            "detail": REVOKED, "reason": "certificate_revoked"}))  # fmt: skip

    def test_no_new_standing_statement_is_a_refusal(self):
        self.judged("refused", said(2, error={
            "code": "http_error", "message": lost_computer.NO_STATEMENT, "http_status": 409}))  # fmt: skip

    def test_another_error_that_mentions_a_refusal_is_not(self):
        for reason, status in (
            ("standing_unavailable", 503),
            ("standing_invalid", 401),
        ):
            text = f"{lost_computer.NO_STATEMENT}; certificate_revoked; standing_denied"
            self.judged("failed", said(2, error={
                "code": "http_error", "message": text, "http_status": status,
                "detail": text, "reason": reason}))  # fmt: skip
        self.judged("failed", said(2, error={
            "code": "http_error", "message": lost_computer.NO_STATEMENT + ".", "http_status": 409}))  # fmt: skip

    def test_no_json_and_a_refusal_with_exit_0_are_not(self):
        self.judged("failed", "certificate_revoked\nexit 2\n")
        self.judged("failed", "exit 1\n")
        self.judged("failed", said(0, error={"http_status": 401, "reason": "certificate_revoked"}))  # fmt: skip


if __name__ == "__main__":
    unittest.main()
