"""Real gateway acceptance probes, each in a fresh process and Hermes home.

Uses the user-paths stack's Hermes world, as test_live_chat.py does. Timing
and fault probes observe or delay completed real client operations; the one
injected fault (mail_failed) is named in its receipt. No replacement client,
server, adapter, model or fabricated event payload is installed. Ordinary-turn
entry observers forward to the real handler, and prompt checks use real Hermes
primitives.

The outage probe needs the run owner to take the registry away and to give it
back while the gateway runs, so it runs from the stage's entry
(scripts/e2e/user_paths_hermes_stack.py), not from here.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

REQUIRED = ("HERMES_AGENT_SOURCE", "HERMES_LIVE_WORLD")
TIMEOUTS = {"team": 240}


def probe(case):
    """The probe's run: its exit status, receipts and output."""
    result = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("live_delivery_probe.py")), case],
        text=True,
        capture_output=True,
        timeout=TIMEOUTS.get(case, 90),
    )
    receipts = []
    for line in (result.stdout + "\n" + result.stderr).splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and ("case" in value or "upstream_hermes" in value):
            receipts.append(value)
            print(json.dumps(value))
    return result, receipts


@unittest.skipUnless(
    all(os.environ.get(k) for k in REQUIRED),
    "requires the user-paths stack's Hermes world",
)
class LiveDeliveryTests(unittest.TestCase):
    def probe(self, case):
        result, receipts = probe(case)
        self.assertEqual(result.returncode, 0, result.stderr[-12000:])
        self.assertTrue(
            any(r.get("case") == case for r in receipts),
            "probe exited without completing acceptance assertions: "
            + result.stderr[-12000:],
        )

    def test_clarify_refusal_and_ordered_content(self):
        self.probe("clarify")

    def test_failed_mail_stays_unread_until_explicit_recovery(self):
        self.probe("mail_failed")

    def test_mail_reply_routes(self):
        self.probe("mail_routes")

    def test_first_contact_notice_stays_local(self):
        self.probe("home_notice")

    def test_strict_team_intake(self):
        self.probe("team")

    def test_a_verified_unlisted_sender_is_refused_by_hermes(self):
        self.probe("unauthorized")

    def test_stream_health(self):
        self.probe("health")

    def test_aweb_cannot_resolve_approval_or_receive_prompt(self):
        self.probe("approval")

    def test_stop_is_content_and_shutdown_leaves_mail_unread(self):
        self.probe("stop")


if __name__ == "__main__":
    unittest.main()
