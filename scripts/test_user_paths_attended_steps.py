"""Controls for the attended person-step driver: a step runs its filled argv
directly, advances only after success, keeps what the original step keeps,
and a refusal or a missing kept field leaves the same step next."""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_user_paths_gate import load

# Stands in for the built aweb: records its argv, answers as told.
FIXTURE = """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FIXTURE_ARGV"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
sys.stdout.write(os.environ.get("FIXTURE_OUT", ""))
sys.exit(int(os.environ.get("FIXTURE_EXIT", "0")))
"""


class AttendedSteps(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.binary = root / "aweb"
        self.binary.write_text(FIXTURE)
        self.binary.chmod(self.binary.stat().st_mode | stat.S_IXUSR)
        self.argv = root / "argv.jsonl"
        with mock.patch.dict(os.environ, AWEB_BIN=str(self.binary)):
            sys.modules.pop("user_paths_aweb", None)
            self.steps = load("user_paths_attended_steps")
        self.lane = self.steps.lane
        self.steps.WORLD = root / "world.json"
        self.steps.STATE = root / "state.json"
        # Values a shell would split or expand: the argv must reach aweb as is.
        inputs = {
            name: f"value {name}; $(false) '*'" for name in self.lane.PERSON_STEP_INPUTS
        }
        self.steps.WORLD.write_text(json.dumps(dict(inputs=inputs, env={})))

    def tearDown(self):
        sys.modules.pop("user_paths_aweb", None)
        self.directory.cleanup()

    def run_next(self, out="", exit_code=0, answers=("1", "1", "")):
        env = dict(
            FIXTURE_ARGV=str(self.argv), FIXTURE_OUT=out, FIXTURE_EXIT=str(exit_code)
        )
        with (
            mock.patch.dict(os.environ, env),
            mock.patch("builtins.input", side_effect=["", *answers]),
            mock.patch("sys.stdout"),
        ):
            return self.steps.run_next()

    def state(self):
        return json.loads(self.steps.STATE.read_text())

    def test_a_step_runs_its_filled_argv_and_keeps_what_the_step_keeps(self):
        first = self.lane.PERSON_STEPS[0]
        answer = {field: f"answered-{field}" for field in first["keep"].values()}
        self.assertEqual(self.run_next(json.dumps(answer)), 0)
        inputs = json.loads(self.steps.WORLD.read_text())["inputs"]
        filled = self.lane.filled_person_step(first, inputs)
        ran = [json.loads(line) for line in self.argv.read_text().splitlines()]
        self.assertEqual(ran, [filled["argv"]])
        state = self.state()
        self.assertEqual(state["next"], 1)
        self.assertEqual(
            state["keeps"],
            {name: f"answered-{field}" for name, field in first["keep"].items()},
        )
        if first["attended"]:
            self.assertEqual(
                state["steps"][0]["attendee_reported"],
                dict(human_key_unlocks="1", signature_lines="1", other_prompts=""),
            )

    def test_a_refused_step_is_recorded_and_stays_next(self):
        # A refusal that still names every kept field: only its exit refuses.
        first = self.lane.PERSON_STEPS[0]
        refusal = json.dumps(
            dict(error=dict(code="refused"), **{f: "x" for f in first["keep"].values()})
        )
        self.assertEqual(self.run_next(refusal, exit_code=2), 1)
        state = self.state()
        self.assertEqual(state["next"], 0)
        self.assertEqual(state["steps"], [])
        self.assertEqual(state["keeps"], {})
        self.assertEqual(
            [(a["exit"], a["stdout"]) for a in state["attempts"]], [(2, refusal)]
        )

    def test_a_success_without_a_kept_field_stays_next(self):
        self.assertEqual(self.run_next(json.dumps({})), 1)
        state = self.state()
        self.assertEqual(state["next"], 0)
        self.assertEqual(state["keeps"], {})
        self.assertEqual(len(state["attempts"]), 1)

    def test_a_step_that_keeps_nothing_advances_on_an_empty_answer(self):
        quiet = next(
            i for i, step in enumerate(self.lane.PERSON_STEPS) if not step["keep"]
        )
        # Every earlier step's kept values, as if those steps had run.
        keeps = {
            name: f"kept-{name}"
            for step in self.lane.PERSON_STEPS[:quiet]
            for name in step["keep"]
        }
        self.steps.STATE.write_text(
            json.dumps(dict(next=quiet, keeps=keeps, steps=[], attempts=[]))
        )
        self.assertEqual(self.run_next(""), 0)
        state = self.state()
        self.assertEqual(state["next"], quiet + 1)
        self.assertEqual(state["keeps"], keeps)
        self.assertEqual(state["steps"][0]["stdout"], "")


if __name__ == "__main__":
    unittest.main()
