"""Controls for the link journey's attended readback rows: each of
registry-proof's rows is judged with their functions from what the person
steps kept, the two stage reads and the reads after release; a row with any
fault is not credited, and the browser's receipt is never judged here."""

import json
import os
import sys
import unittest
from unittest import mock

from test_user_paths_gate import load

ORIGIN = "https://link.localhost:8443"
PERSON, KEY, ACCOUNT = "did:aw:p", "did:key:p", "acct"


def load_readback():
    with mock.patch.dict(os.environ, dict(AWEB_BIN="/unused")):
        for name in ("user_paths_aweb", "user_paths_link"):
            sys.modules.pop(name, None)
        try:
            return load("user_paths_link_readback")
        finally:
            for name in ("user_paths_aweb", "user_paths_link"):
                sys.modules.pop(name, None)


def keeps(**changes):
    kept = dict(
        person=PERSON,
        person_key=KEY,
        link_status="pending",
        link_service=ORIGIN,
        link_account=ACCOUNT,
        link_address="person-1@example.test",
        link_person=PERSON,
    )
    kept.update(changes)
    return kept


UNLINKED = dict(linked="0", membership="[]", assignments="3")


def stages(**changes):
    staged = dict(
        before=dict(UNLINKED),
        arrival=dict(
            account_id=ACCOUNT, candidate_did_key=KEY, arrived_at="t1", decided_at=None
        ),
    )
    staged.update(changes)
    return staged


def readback(**changes):
    read = dict(
        registry_key=KEY,
        challenge=dict(
            account_id=ACCOUNT, candidate_did_key=KEY, arrived_at="t1", decided_at="t2"
        ),
        linked=dict(
            account_id=ACCOUNT, did_aw=PERSON, issuer_domain="acme.test", linked_at="t2"
        ),
        after=dict(dict(UNLINKED), linked="1"),
    )
    read.update(changes)
    return read


class Rows(unittest.TestCase):
    def setUp(self):
        self.readback = load_readback()

    def judged(self, kept=None, staged=None, read=None):
        return dict(
            self.readback.rows(
                kept if kept is not None else keeps(),
                staged if staged is not None else stages(),
                read if read is not None else readback(),
                ORIGIN,
            )
        )

    def test_a_whole_journey_credits_every_judged_row(self):
        judged = self.judged()
        self.assertEqual(list(judged), [name for name, _ in self.readback.ROWS])
        self.assertTrue(all(faults == [] for faults in judged.values()), judged)

    def row(self, number, **kwargs):
        return self.judged(**kwargs)[self.readback.ROWS[number - 1][0]]

    def test_row_1_needs_the_registry_to_hold_the_persons_own_key(self):
        self.assertTrue(self.row(1, read=readback(registry_key="did:key:other")))
        self.assertTrue(self.row(1, read=readback(registry_key=None)))

    def test_row_2_needs_the_proposal_and_its_arrival(self):
        self.assertTrue(self.row(2, kept=keeps(link_status="linked")))
        self.assertTrue(self.row(2, kept=keeps(link_service="https://elsewhere")))
        self.assertTrue(self.row(2, staged=stages(arrival=dict(error="read failed"))))
        self.assertTrue(self.row(2, staged=stages(arrival=None)))
        decided = dict(stages()["arrival"], decided_at="t0")
        self.assertTrue(self.row(2, staged=stages(arrival=decided)))

    def test_row_3_needs_the_confirmed_link_to_that_account(self):
        self.assertTrue(self.row(3, read=readback(linked=None)))
        other = dict(readback()["linked"], account_id="other")
        self.assertTrue(self.row(3, read=readback(linked=other)))
        undecided = dict(readback()["challenge"], decided_at=None)
        self.assertTrue(self.row(3, read=readback(challenge=undecided)))

    def test_row_3_binds_the_confirmation_to_the_proposed_account(self):
        self.assertEqual(self.row(3), [])
        # NAapp Review's witness: the kept answer and the arrival name the
        # proposed account; the decided challenge and the people row both
        # name another one.
        moved = readback(
            challenge=dict(readback()["challenge"], account_id="other"),
            linked=dict(readback()["linked"], account_id="other"),
        )
        self.assertTrue(self.row(3, read=moved))
        # The arrival is the proposal's own read: it must name that account.
        elsewhere = dict(stages()["arrival"], account_id="other")
        self.assertTrue(self.row(3, staged=stages(arrival=elsewhere)))
        self.assertTrue(self.row(3, kept=keeps(link_account="other")))

    def test_row_3_needs_the_saved_arrival(self):
        self.assertEqual(
            self.row(3, staged=stages(arrival=None)), ["the arrival read is None"]
        )
        self.assertEqual(
            self.row(3, staged=stages(arrival=dict(error="read failed"))),
            ["the arrival read is {'error': 'read failed'}"],
        )

    def test_an_unfinished_arrival_earns_neither_arrival_row(self):
        with mock.patch.dict(os.environ, dict(AWEB_BIN="/unused")):
            for name in (
                "user_paths_aweb",
                "user_paths_attended_steps",
                "user_paths_link",
            ):
                sys.modules.pop(name, None)
            try:
                unread = load("user_paths_link_steps").ARRIVAL_UNREAD
            finally:
                for name in (
                    "user_paths_aweb",
                    "user_paths_attended_steps",
                    "user_paths_link",
                ):
                    sys.modules.pop(name, None)
        staged = stages(arrival=dict(unread))
        expected = [f"the arrival read is {unread!r}"]
        self.assertEqual(self.row(2, staged=staged), expected)
        self.assertEqual(self.row(3, staged=staged), expected)

    def test_row_4_needs_no_membership_change_from_an_unlinked_start(self):
        self.assertTrue(self.row(4, staged=stages(before=dict(UNLINKED, linked="1"))))
        self.assertTrue(self.row(4, staged=stages(before=dict(error="read failed"))))
        changed = dict(readback()["after"], membership='[["t","k","p","human",null]]')
        self.assertTrue(self.row(4, read=readback(after=changed)))
        assigned = dict(readback()["after"], assignments="4")
        self.assertTrue(self.row(4, read=readback(after=assigned)))

    def test_a_failed_or_missing_read_is_named_in_the_fault(self):
        failed = stages(
            arrival=dict(error="read failed"), before=dict(error="read failed")
        )
        self.assertEqual(
            self.row(2, staged=failed), ["the arrival read is {'error': 'read failed'}"]
        )
        self.assertEqual(
            self.row(3, staged=failed), ["the before read is {'error': 'read failed'}"]
        )
        self.assertEqual(
            self.row(4, staged=failed), ["the before read is {'error': 'read failed'}"]
        )
        self.assertEqual(
            self.row(4, read=readback(after=None)), ["the after read is None"]
        )

    def test_a_judge_that_cannot_run_is_a_fault(self):
        def broken(*args):
            raise KeyError("challenge")

        with mock.patch.object(self.readback, "ROWS", [("row", broken)]):
            self.assertEqual(
                self.judged(), {"row": ["could not be judged: KeyError('challenge')"]}
            )

    def test_nothing_kept_credits_nothing(self):
        judged = self.judged(kept={}, staged={}, read={})
        self.assertTrue(all(faults for faults in judged.values()), judged)

    def test_the_browser_receipt_is_not_a_judged_row(self):
        names = " ".join(name for name, _ in self.readback.ROWS)
        self.assertNotIn("browser", names)
        self.assertIn("browser", self.readback.EXTERNAL[0])
        # The browser side is attributed to the product's own tests.
        self.assertNotIn("Dashboard", self.readback.EXTERNAL[0])
        self.assertIn("aweb-cloud main 6a7bdda", self.readback.EXTERNAL[0])


if __name__ == "__main__":
    unittest.main()
