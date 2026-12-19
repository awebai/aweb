"""Controls for case k's judges (founder_journey.py check_k*), from AW Tests' shapes at 21c5c074 (f0f4a64f): each
judge accepts the specified answer and refuses each way it can be wrong. Run: python3 -B controls_case_k.py"""

import unittest

import founder_journey as fj

S = "https://service.awebai.org"
FOUNDER, FOUNDER_KEY = "did:aw:founder", "did:key:zFounder"
BOB, BOB_KEY = "did:aw:bob", "did:key:zBob"
TEAM = f"admin:{fj.DOMAIN}"


def signs(person, n, operation="op"):
    return "".join(
        f"Sign as {person} to signature {i}: {operation}; described.\n"
        for i in range(1, n + 1)
    )


READING = f"Reading as founder in {TEAM}, at {S}.\n"
UNLOCK = f"Unlock human {BOB} for connect.\nPassphrase for that human key: \n"


class Prompts(unittest.TestCase):
    def test_signatures_are_numbered_from_one_contiguously_and_name_the_person(self):
        self.assertEqual(fj.signatures(signs(BOB, 3), BOB), 3)
        self.assertEqual(fj.signatures("noise\n" + signs(BOB, 2) + "more\n", BOB), 2)
        for text in (
            signs(BOB, 0),
            f"Sign as {BOB} to signature 2: op; d.\n",
            signs(BOB, 1) + f"Sign as {BOB} to signature 3: op; d.\n",
            signs(FOUNDER, 2),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.signatures(text, BOB)

    def test_unlock_prompts_are_counted_exactly(self):
        fj.check_unlocks(UNLOCK, BOB, 1)
        fj.check_unlocks("", FOUNDER, 0)
        for text, want in ((UNLOCK * 2, 1), ("", 1), (UNLOCK, 0)):
            with self.assertRaises(fj.Unexpected):
                fj.check_unlocks(text, BOB, want)


class Mail(unittest.TestCase):
    SENT = {
        "conversation_id": "c1",
        "delivered_at": "2026-12-08T00:00:00Z",
        "message_id": "m1",
        "recipient_did": FOUNDER_KEY,
        "recipient_stable_id": FOUNDER,
        "status": "delivered",
    }

    def test_k5_bob_s_message_is_delivered_with_exactly_the_specified_keys(self):
        self.assertEqual(
            fj.check_sent(
                self.SENT, 0, UNLOCK + signs(BOB, 2), BOB, FOUNDER, FOUNDER_KEY
            ),
            "m1",
        )
        for bad in (
            {**self.SENT, "status": "sent"},
            {**self.SENT, "recipient_stable_id": BOB},
            {**self.SENT, "recipient_did": BOB_KEY},
            {**self.SENT, "extra": 1},
            {k: v for k, v in self.SENT.items() if k != "delivered_at"},
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_sent(bad, 0, UNLOCK + signs(BOB, 2), BOB, FOUNDER, FOUNDER_KEY)
        for transcript in (
            UNLOCK + signs(BOB, 1),
            signs(BOB, 2),
            UNLOCK * 2 + signs(BOB, 2),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_sent(self.SENT, 0, transcript, BOB, FOUNDER, FOUNDER_KEY)

    def test_k6_the_founder_reads_bob_s_message_verified(self):
        message = {
            "message_id": "m1",
            "from_alias": "bob",
            "from_stable_id": BOB,
            "from_did": BOB_KEY,
            "body": "From Bob",
            "subject": "Hello",
            "verification_status": "verified",
        }
        inbox = {"messages": [message], "has_more": False, "next_cursor": None}
        fj.check_inbox(inbox, 0, READING, "m1", BOB, BOB_KEY, FOUNDER)
        for key, value in (
            ("from_alias", "carol"),
            ("from_stable_id", FOUNDER),
            ("from_did", "did:key:zOther"),
            ("body", "From Bob\n"),
            ("subject", "Hi"),
            ("verification_status", "unverified"),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_inbox(
                    {**inbox, "messages": [{**message, key: value}]},
                    0,
                    READING,
                    "m1",
                    BOB,
                    BOB_KEY,
                    FOUNDER,
                )
        for bad in ({**inbox, "messages": []}, {"items": [message]}):
            with self.assertRaises(fj.Unexpected):
                fj.check_inbox(bad, 0, READING, "m1", BOB, BOB_KEY, FOUNDER)
        with self.assertRaises(fj.Unexpected):
            fj.check_inbox(
                inbox,
                0,
                UNLOCK.replace(BOB, FOUNDER) + READING,
                "m1",
                BOB,
                BOB_KEY,
                FOUNDER,
            )


if __name__ == "__main__":
    unittest.main()
