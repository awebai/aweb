"""Controls for the link journey's person-step driver: the attended driver
over registry-proof's link steps, which reads the link store just before
the link step runs ("before") and, only when it succeeded, right after it in
the same saved state ("arrival"). No read answers or waits for a prompt."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

from test_user_paths_attended_steps import FIXTURE
from test_user_paths_gate import load


class LinkSteps(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.binary = root / "aweb"
        self.binary.write_text(FIXTURE)
        self.binary.chmod(self.binary.stat().st_mode | stat.S_IXUSR)
        self.argv = root / "argv.jsonl"
        with mock.patch.dict(os.environ, AWEB_BIN=str(self.binary)):
            for name in (
                "user_paths_aweb",
                "user_paths_attended_steps",
                "user_paths_link",
            ):
                sys.modules.pop(name, None)
            self.driver = load("user_paths_link_steps")
        self.attended = self.driver.attended
        self.link = self.driver.link
        self.attended.WORLD = root / "world.json"
        self.attended.STATE = root / "state.json"
        inputs = {name: f"value-{name}" for name in self.link.lane.PERSON_STEP_INPUTS}
        self.attended.WORLD.write_text(json.dumps(dict(inputs=inputs, env={})))
        self.reads = []

        def read(sql, *args):
            # What the command had run when each read happened.
            self.reads.append((sql, args, len(self.ran())))
            if "count(*)::text AS linked" in sql:
                return dict(linked="0")
            if "AS membership" in sql:
                return dict(membership="[]")
            if "AS assignments" in sql:
                return dict(assignments="0")
            return dict(
                account_id="acct",
                candidate_did_key="did:key:p",
                arrived_at="t",
                decided_at=None,
            )

        self.store_read = self.driver.read
        self.driver.read = read

    def tearDown(self):
        for name in ("user_paths_aweb", "user_paths_attended_steps", "user_paths_link"):
            sys.modules.pop(name, None)
        self.directory.cleanup()

    def at_link_step(self):
        """State as the last person step left it: the link step is next."""
        self.attended.STATE.write_text(
            json.dumps(
                dict(
                    next=len(self.link.LINK_PERSON_STEPS),
                    keeps=dict(person="did:aw:p", person_key="did:key:p"),
                    steps=[],
                    attempts=[],
                )
            )
        )

    def run_next(self, out="", exit_code=0, answers=("", "1", "1", "")):
        env = dict(
            FIXTURE_ARGV=str(self.argv), FIXTURE_OUT=out, FIXTURE_EXIT=str(exit_code)
        )
        with (
            mock.patch.dict(os.environ, env),
            mock.patch("builtins.input", side_effect=answers),
            mock.patch("sys.stdout"),
        ):
            return self.driver.run_next()

    def ran(self):
        if not self.argv.exists():
            return []
        return [json.loads(line) for line in self.argv.read_text().splitlines()]

    def state(self):
        return json.loads(self.attended.STATE.read_text())

    def linked_answer(self):
        return json.dumps(
            dict(
                status="pending",
                service="https://link.localhost:8443",
                account="acct",
                address="person@example.test",
                did_aw="did:aw:p",
            )
        )

    def test_its_reads_are_of_the_link_database(self):
        asked = []
        with mock.patch.object(
            self.driver.lane,
            "server_row",
            lambda sql, *args, **kw: asked.append((sql, args, kw)),
        ):
            self.store_read("SELECT 1", "x")
        self.assertEqual(asked, [("SELECT 1", ("x",), dict(database="link"))])

    def test_the_steps_are_the_link_person_steps_then_the_link_step(self):
        self.assertEqual(
            self.driver.STEPS, self.link.LINK_PERSON_STEPS + [self.link.LINK_STEP]
        )

    def test_before_is_read_before_the_link_step_runs_and_arrival_after(self):
        self.at_link_step()
        self.assertEqual(self.run_next(self.linked_answer()), 0)
        self.assertEqual(len(self.ran()), 1)
        self.assertEqual(self.ran()[0][:3], ["id", "human", "link"])
        before = [
            r
            for r in self.reads
            if "people WHERE did_aw" in r[0]
            or "AS membership" in r[0]
            or "AS assignments" in r[0]
        ]
        arrival = [r for r in self.reads if r[0] == self.link.READS["challenge"]]
        self.assertTrue(before and all(ran == 0 for _, _, ran in before))
        self.assertEqual(
            [(args, ran) for _, args, ran in arrival], [(("did:aw:p",), 1)]
        )
        stages = self.state()["stages"]
        self.assertEqual(
            stages["before"], dict(linked="0", membership="[]", assignments="0")
        )
        self.assertEqual(stages["arrival"]["account_id"], "acct")
        self.assertEqual(self.state()["keeps"]["link_account"], "acct")

    def test_the_arrival_is_saved_before_the_step_is_announced_done(self):
        self.at_link_step()
        real_print = print

        def interrupted_at_done(*args, **kwargs):
            if args and "done." in str(args[0]):
                raise KeyboardInterrupt
            return real_print(*args, **kwargs)

        with mock.patch("builtins.print", interrupted_at_done):
            with self.assertRaises(KeyboardInterrupt):
                self.run_next(self.linked_answer(), answers=("",))
        state = self.state()
        self.assertEqual(state["next"], len(self.driver.STEPS))
        self.assertEqual(state["stages"]["arrival"]["account_id"], "acct")

    def test_an_interrupt_during_the_arrival_read_keeps_the_completed_step(self):
        self.at_link_step()
        answered = self.driver.read

        def interrupted(sql, *args):
            if sql == self.link.READS["challenge"]:
                raise KeyboardInterrupt
            return answered(sql, *args)

        self.driver.read = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.run_next(self.linked_answer(), answers=("",))
        state = self.state()
        # The signed proposal's public outcome and the owed report are saved.
        self.assertEqual(state["next"], len(self.driver.STEPS))
        self.assertEqual(state["steps"][-1]["name"], self.link.LINK_STEP["name"])
        self.assertEqual(state["keeps"]["link_account"], "acct")
        self.assertEqual(state["keeps"]["link_status"], "pending")
        self.assertEqual(state["pending_report"], len(state["steps"]) - 1)
        # The observation is unfinished, said so, and earns nothing.
        self.assertEqual(state["stages"]["arrival"], self.driver.ARRIVAL_UNREAD)
        self.assertIn("error", self.driver.ARRIVAL_UNREAD)
        # Resuming finishes only the report; the proposal is not repeated.
        self.driver.read = answered
        self.assertEqual(self.run_next(answers=("1", "1", "")), 0)
        self.assertEqual(len(self.ran()), 1)
        self.assertNotIn("pending_report", self.state())
        self.assertEqual(self.state()["stages"]["arrival"], self.driver.ARRIVAL_UNREAD)

    def test_a_refused_link_step_reads_no_arrival(self):
        self.at_link_step()
        self.assertEqual(self.run_next(exit_code=2), 1)
        self.assertEqual(self.state()["stages"]["arrival"], self.driver.ARRIVAL_UNREAD)
        self.assertFalse(
            [r for r in self.reads if r[0] == self.link.READS["challenge"]]
        )

    def test_a_read_that_fails_is_recorded_and_the_step_still_runs(self):
        self.at_link_step()

        def failing(sql, *args):
            raise AssertionError("server read-back exited 1")

        self.driver.read = failing
        self.assertEqual(self.run_next(self.linked_answer()), 0)
        self.assertEqual(len(self.ran()), 1)
        stages = self.state()["stages"]
        self.assertEqual(stages["before"], dict(error="server read-back exited 1"))
        self.assertEqual(stages["arrival"], dict(error="server read-back exited 1"))

    def test_no_other_step_reads(self):
        first = self.link.LINK_PERSON_STEPS[0]
        answer = {field: f"answered-{field}" for field in first["keep"].values()}
        self.assertEqual(self.run_next(json.dumps(answer)), 0)
        self.assertEqual(self.reads, [])
        self.assertNotIn("stages", self.state())

    def test_stopping_before_the_link_step_reads_nothing(self):
        self.at_link_step()
        self.assertEqual(self.run_next(answers=(KeyboardInterrupt(),)), 130)
        self.assertEqual(self.reads, [])
        self.assertEqual(self.ran(), [])

    def test_after_the_link_step_the_journey_is_done(self):
        self.at_link_step()
        self.run_next(self.linked_answer())
        with mock.patch("builtins.print") as printed:
            self.assertEqual(self.run_next(), 0)
        self.assertIn("done", " ".join(str(c.args[0]) for c in printed.call_args_list))
        self.assertEqual(len(self.ran()), 1)


if __name__ == "__main__":
    unittest.main()
