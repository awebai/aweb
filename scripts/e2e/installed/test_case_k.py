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


TOLD = f"Signing as {FOUNDER}: connect.\n"
READING = f"Reading as founder in {TEAM}, at {S}.\n"
UNLOCK = f"Unlock human {BOB} for connect.\nPassphrase for that human key: \n"


class Registration(unittest.TestCase):
    K1 = {
        "status": "created",
        "controller_did": "did:key:zAdmin",
        "awid_team_id": TEAM,
        "service_url": S,
        "dry_run": False,
    }

    def test_k1_a_fresh_registration_is_created_for_the_admin_team_at_s_and_names_the_controller(
        self,
    ):
        self.assertEqual(fj.check_k1(self.K1, 0, S), "did:key:zAdmin")
        for key, value in (
            ("status", "registered"),
            ("controller_did", ""),
            ("awid_team_id", "admin:other.test"),
            ("service_url", S + "/"),
            ("dry_run", True),
            ("dry_run", None),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_k1({**self.K1, key: value}, 0, S)
        with self.assertRaises(fj.Unexpected):
            fj.check_k1({k: v for k, v in self.K1.items() if k != "dry_run"}, 0, S)
        with self.assertRaises(fj.Unexpected):
            fj.check_k1(self.K1, 1, S)

    def test_k2_publishes_s_for_the_admin_team_under_k1_s_key(self):
        answer = {
            "status": "published",
            "team_id": TEAM,
            "server_url": S,
            "team_did_key": "did:key:zAdmin",
            "audience": "aweb",
            "issued_at": "2026-12-08T00:00:00Z",
            "registry_url": fj.DEFAULT_ORIGIN,
        }
        fj.check_k2(answer, 0, S, "did:key:zAdmin")
        for key, value in (
            ("status", "verified"),
            ("team_id", "admin:other.test"),
            ("server_url", S + "/"),
            ("team_did_key", "did:key:zOther"),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_k2({**answer, key: value}, 0, S, "did:key:zAdmin")
        for missing in ("audience", "issued_at", "registry_url"):
            with self.assertRaises(fj.Unexpected):
                fj.check_k2(
                    {k: v for k, v in answer.items() if k != missing},
                    0,
                    S,
                    "did:key:zAdmin",
                )
        with self.assertRaises(fj.Unexpected):
            fj.check_k2(answer, 1, S, "did:key:zAdmin")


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


class Connect(unittest.TestCase):
    def answer(self, alias, person):
        return {
            "status": "connected",
            "team_id": TEAM,
            "alias": alias,
            "aweb_url": S,
            "workspace_id": "w1",
            "stable_id": person,
            "address": f"{fj.DOMAIN}/{alias}",
            "identity_scope": "team",
        }

    def test_k3_bob_connects_at_his_terminal_with_one_unlock(self):
        fj.check_connected(
            self.answer("bob", BOB),
            0,
            UNLOCK + signs(BOB, 2),
            S,
            "bob",
            BOB,
            unlocks=1,
            least=1,
        )
        for key, value in (
            ("status", "registered"),
            ("team_id", "admin:other.test"),
            ("aweb_url", S + "/api"),
            ("workspace_id", ""),
            ("alias", "founder"),
            ("stable_id", FOUNDER),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_connected(
                    {**self.answer("bob", BOB), key: value},
                    0,
                    UNLOCK + signs(BOB, 1),
                    S,
                    "bob",
                    BOB,
                    unlocks=1,
                    least=1,
                )
        with self.assertRaises(fj.Unexpected):
            fj.check_connected(
                self.answer("bob", BOB),
                0,
                signs(BOB, 1),
                S,
                "bob",
                BOB,
                unlocks=1,
                least=1,
            )

    def test_k4_the_founder_connects_with_no_unlock(self):
        fj.check_connected(
            self.answer("founder", FOUNDER),
            0,
            TOLD,
            S,
            "founder",
            FOUNDER,
            unlocks=0,
            least=1,
        )
        with self.assertRaises(fj.Unexpected):
            fj.check_connected(
                self.answer("founder", FOUNDER),
                0,
                UNLOCK.replace(BOB, FOUNDER) + TOLD,
                S,
                "founder",
                FOUNDER,
                unlocks=0,
                least=1,
            )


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
